//go:build linux

package integration

import (
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"

	"github.com/wafio/wafio-agent-host/internal/ebpf"
)

// newestMap opens the map this process loaded last with the name, which the
// kernel cuts to 15 bytes, and the type.
func newestMap(t *testing.T, name string, typ cebpf.MapType) *cebpf.Map {
	t.Helper()
	if len(name) > 15 {
		name = name[:15]
	}
	var found *cebpf.Map
	for id := cebpf.MapID(0); ; {
		next, err := cebpf.MapGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		id = next
		m, err := cebpf.NewMapFromID(id)
		if err != nil {
			continue // unloaded since
		}
		if info, err := m.Info(); err != nil || info.Name != name || info.Type != typ {
			_ = m.Close()
			continue
		}
		if found != nil {
			_ = found.Close()
		}
		found = m
	}
	if found == nil {
		t.Fatalf("no %v map %q", typ, name)
	}
	t.Cleanup(func() { _ = found.Close() })
	return found
}

// echo is an ICMP echo message with its checksum.
func echo(typ byte) []byte {
	b := []byte{typ, 0, 0, 0, 0x12, 0x34, 0, 1}
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	sum = ^(sum>>16 + sum&0xffff)
	b[2], b[3] = byte(sum>>8), byte(sum)
	return b
}

// TestVMScenarioOtherProtocols sends real packets of protocols without ports
// under a default deny in both directions, in each mode of
// port_policy_config.other_proto, and with protocol rules.
func TestVMScenarioOtherProtocols(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	const web, closedUDP, icmp, gre = 18443, 18999, 1, 47
	n := newLabNet(t)
	m := startLabFirewall(t, n, ebpf.ComputeMapSizes(0.001, labCPUs(t)), "protocols")
	webAddr := net.JoinHostPort(n.hostAddr.String(), strconv.Itoa(web))
	serveLegit(t, webAddr)
	if err := m.UpdateGlobalConfig(ebpf.GlobalConfigAPI{Enabled: true, EnableConntrack: true}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []ebpf.PortPolicyAPI{
		{Port: web, Proto: "tcp", Direction: "ingress", Action: "allow"},
		{Port: closedUDP, Proto: "udp", Direction: "egress", Action: "allow"},
	} {
		if err := m.AddPortPolicy(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.UpdatePortPolicyConfig(ebpf.PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "deny"}); err != nil {
		t.Fatal(err)
	}
	config := newestMap(t, "wafio_port_policy_config", cebpf.Array)
	rules := newestMap(t, "wafio_port_policy", cebpf.Hash)

	// received reports whether a packet of the protocol whose first byte is
	// typ (any when negative) reaches a raw socket of this host after act.
	received := func(proto, typ int, act func()) bool {
		t.Helper()
		c, err := net.ListenPacket("ip4:"+strconv.Itoa(proto), n.hostAddr.String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		act()
		_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		buf := make([]byte, 256)
		for {
			k, _, err := c.ReadFrom(buf)
			if err != nil {
				return false
			}
			if k > 0 && (typ < 0 || int(buf[0]) == typ) {
				return true
			}
		}
	}
	fromPeer := func(proto int, payload []byte) func() {
		return func() {
			n.send("ip %d %s %s", proto, n.hostAddr, hex.EncodeToString(payload))
			n.expect("ip sent", 5*time.Second)
		}
	}
	for _, tc := range []struct {
		name                                string
		mode                                uint32
		rules                               bool
		pingIn, pingOut, greIn, unreachable bool
	}{
		{"allow", 0, false, true, true, true, true},
		{"essential", 1, false, true, false, false, true},
		{"deny", 2, false, false, false, false, false},
		{"essential with rules", 1, true, true, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := config.Put(uint32(0), ebpf.PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: 1, Pad: tc.mode | tc.mode<<8}); err != nil {
				t.Fatal(err)
			}
			if tc.rules {
				for _, k := range []ebpf.PortPolicyKey{{Proto: gre, Direction: ebpf.PortDirIngress}, {Proto: icmp, Direction: ebpf.PortDirEgress}} {
					if err := rules.Put(k, ebpf.PortPolicyVal{}); err != nil {
						t.Fatal(err)
					}
				}
			}
			check := func(what string, got, want bool) {
				t.Helper()
				if got != want {
					t.Errorf("%s: passed=%v, want %v", what, got, want)
				}
			}
			check("ping from the peer", received(icmp, 8, fromPeer(icmp, echo(8))), tc.pingIn)
			check("answer to a ping of this host", received(icmp, 0, func() {
				_ = sendIP(strconv.Itoa(icmp), n.peerAddr.String(), echo(8)) // the drop may be reported here
			}), tc.pingOut)
			check("GRE from the peer", received(gre, -1, fromPeer(gre, make([]byte, 8))), tc.greIn)

			// The port unreachable of the peer ends a UDP request at once.
			c, err := net.Dial("udp", net.JoinHostPort(n.peerAddr.String(), strconv.Itoa(closedUDP)))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
			if _, err := c.Write([]byte("hi")); err != nil {
				t.Fatal(err)
			}
			_, err = c.Read(make([]byte, 8))
			check("ICMP error of a UDP request", errors.Is(err, syscall.ECONNREFUSED), tc.unreachable)

			n.send("probe %s %s", webAddr, n.peerAddr)
			check("request to an allowed port", n.expect("probe", 10*time.Second) == "ok", true)
		})
	}
}

// TestVMScenarioForgedScanSparesPeer sends a port scan with the address of a peer this
// host has a connection to: the peer's data keeps arriving, and the scan is
// counted.
func TestVMScenarioForgedScanSparesPeer(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	m := startLabFirewall(t, n, ebpf.ComputeMapSizes(0.001, labCPUs(t)), "scan")
	if err := m.UpdateGlobalConfig(ebpf.GlobalConfigAPI{Enabled: true, EnableConntrack: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.UpdatePortScanConfig(ebpf.PortScanConfigAPI{Enabled: true, WindowMs: 60000, MaxUniquePorts: 10, DropOnDetect: true}); err != nil {
		t.Fatal(err)
	}
	server := net.JoinHostPort(n.peerAddr.String(), "18443")
	n.send("push %s", server)
	n.expect("push-listening", 5*time.Second)
	c, err := net.DialTimeout("tcp", server, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	n.expect("push-accepted", 5*time.Second)

	n.send("abuse scan %s:1000 %s 200 1000", n.hostAddr, n.peerAddr)
	n.expect("abuse sent=", 10*time.Second)
	n.send("pushnow")
	n.expect("pushed 1", 5*time.Second)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 16)); err != nil {
		t.Errorf("data of the open connection after the scan: %v", err)
	}
	metrics, err := m.ReadMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if metrics.PortScanDrops == 0 {
		t.Error("the scan was not dropped")
	}
}
