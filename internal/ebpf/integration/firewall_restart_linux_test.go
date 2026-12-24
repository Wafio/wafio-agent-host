//go:build linux

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/wafio/wafio-agent-host/internal/agent"
	"github.com/wafio/wafio-agent-host/internal/ebpf"
)

// A restart of the agent in front of containers: their connections go on, and
// nothing passes that the policy refuses.

const labPublishedPort = 18080 // of the host, for labNAT

// labNAT makes ct reachable the way a container runtime does: its first address
// leaves through n under the host's, and labPublishedPort of the host leads to
// its labWebPort. Its second address stays routed.
func labNAT(t *testing.T, n, ct *labNet) {
	t.Helper()
	labTranslate(t, "ip", n, ct.peerAddr)
}

func labTranslate(t *testing.T, family string, n *labNet, container netip.Addr) {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("needs nft")
	}
	nft := func(rules string) error {
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft: %w: %s", err, out)
		}
		return nil
	}
	if err := nft(fmt.Sprintf(`table %[1]s wafio_lab {
	chain post {
		type nat hook postrouting priority 100;
		oifname %[2]q %[1]s saddr %[3]s masquerade
	}
	chain pre {
		type nat hook prerouting priority -100;
		iifname %[2]q tcp dport %[4]d dnat to %[5]s
	}
}
`, family, n.upperIf, container, labPublishedPort, netip.AddrPortFrom(container, labWebPort))); err != nil {
		if strings.Contains(err.Error(), "Operation not supported") {
			t.Skipf("no address translation on this kernel; scripts/kernel-lab/run.sh has it: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := nft("delete table " + family + " wafio_lab\n"); err != nil {
			t.Error(err)
		}
	})
}

// labIPv6 gives n and ct IPv6 addresses, with ct's first behind labPublishedPort
// of the host, and returns those of the host and of ct. IPv6 has one switch for
// forwarding on all interfaces.
func labIPv6(t *testing.T, n, ct *labNet) (host, container netip.Addr) {
	t.Helper()
	const forwarding = "/proc/sys/net/ipv6/conf/all/forwarding"
	was, err := os.ReadFile(forwarding)
	if err != nil {
		t.Skipf("no IPv6 on this kernel: %v", err)
	}
	if err := os.WriteFile(forwarding, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.WriteFile(forwarding, was, 0o644) })
	host, container = netip.MustParseAddr("fd57:4146:1::1"), netip.MustParseAddr("fd57:4146:2::2")
	for _, side := range []struct {
		net              *labNet
		here, peer, dest string
	}{
		{n, "fd57:4146:1::1", "fd57:4146:1::2", "fd57:4146:2::/64"},
		{ct, "fd57:4146:2::1", "fd57:4146:2::2", "fd57:4146:1::/64"},
	} {
		link, err := netlink.LinkByName(side.net.upperIf)
		if err != nil {
			t.Fatal(err)
		}
		if err := addAddr(link, side.here+"/64"); err != nil {
			t.Fatal(err)
		}
		side.net.send("addr %s/64", side.peer)
		side.net.send("route %s %s", side.dest, side.here)
		for _, what := range []string{"addr", "route"} {
			if got := side.net.expect(what, 5*time.Second); got != "ok" {
				t.Fatalf("%s of the peer: %s", what, got)
			}
		}
	}
	labTranslate(t, "ip6", n, container)
	return host, container
}

// labUpper makes the firewall's interface a member of a bond or a bridge, which
// takes over its address.
func labUpper(t *testing.T, n *labNet, kind string) {
	t.Helper()
	attrs := netlink.NewLinkAttrs()
	attrs.Name = "wu" + strings.TrimPrefix(n.hostIf, "wl")
	var upper netlink.Link = &netlink.Bridge{LinkAttrs: attrs}
	if kind == "bond" {
		bond := netlink.NewLinkBond(attrs)
		bond.Mode = netlink.BOND_MODE_ACTIVE_BACKUP
		upper = bond
	}
	if err := netlink.LinkAdd(upper); err != nil {
		t.Skipf("no %s on this kernel: %v", kind, err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(upper) })
	host, err := netlink.LinkByName(n.hostIf)
	if err != nil {
		t.Fatal(err)
	}
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: n.hostAddr.AsSlice(), Mask: net.CIDRMask(24, 32)}}
	for _, step := range []func() error{
		func() error { return netlink.AddrDel(host, addr) },
		func() error { return netlink.LinkSetDown(host) }, // a bond takes no member that is up
		func() error { return netlink.LinkSetMaster(host, upper) },
		func() error { return netlink.LinkSetUp(host) },
		func() error { return netlink.LinkSetUp(upper) },
		func() error { return netlink.AddrAdd(upper, addr) },
	} {
		if err := step(); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
	n.upperIf = attrs.Name
}

// labAgent is the firewall part of the agent on n.
type labAgent struct {
	t    *testing.T
	n    *labNet
	stop func()
}

// labRestartPin is the pin path all starts of a labAgent share.
const labRestartPin = "restart"

// labOpen refuses nothing.
func labOpen() map[string]any {
	return labRules(map[string]any{"port_policy_config": ebpf.PortPolicyConfigAPI{Enabled: true, DefaultIngress: "allow", DefaultEgress: "allow"}})
}

// labRules lets the containers reach labWebPort of others and be reached on
// labPublishedPort, and denies the rest. A state for savedPolicy.
func labRules(more map[string]any) map[string]any {
	allow := func(port uint16, dir string) ebpf.PortPolicyAPI {
		return ebpf.PortPolicyAPI{Port: port, Proto: "tcp", Direction: dir, Action: "allow"}
	}
	config := ebpf.DefaultFullConfigAPI()
	config.Global = ebpf.GlobalConfigAPI{Enabled: true, EnableConntrack: true}
	state := map[string]any{
		"config":             config,
		"port_policy_config": ebpf.PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "deny"},
		"port_policies":      []ebpf.PortPolicyAPI{allow(22, "ingress"), allow(labWebPort, "egress"), allow(labPublishedPort, "ingress")},
	}
	for k, v := range more {
		state[k] = v
	}
	return state
}

// start does what a start of the agent does with this saved policy and a control
// plane that does not answer. between runs after the attach, before the policy
// and the connections come back.
func (a *labAgent) start(state map[string]any, between func(m *ebpf.Manager)) {
	t := a.t
	t.Helper()
	m := startLabFirewall(t, a.n, ebpf.ComputeMapSizes(0.001, labCPUs(t)), labRestartPin)
	if between != nil {
		between(m)
	}

	dir := t.TempDir()
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(map[string]any{"version": 1, "generation": 1, "saved_at": time.Now().UTC(), "ebpf_state": json.RawMessage(raw)})
	if err != nil {
		t.Fatal(err)
	}
	saved, cert := filepath.Join(dir, "saved.json"), filepath.Join(dir, "cert")
	for path, data := range map[string][]byte{saved: record, cert: []byte("none")} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("WAFIO_FIREWALL_STATE_FILE", saved)
	agent.SetEBPFManagers(m, nil)
	ctx, cancel := context.WithCancel(context.Background())
	agent.RestoreHostFirewall(ctx, "192.0.2.1:9090", m)
	if err := agent.EnableEBPFGRPCStream("192.0.2.1:9090", "", cert, cert, cert, "lab", ""); err != nil {
		t.Fatal(err)
	}
	agent.StartEBPFGRPCStreamIfConfigured(ctx)
	a.stop = func() {
		cancel()
		agent.WaitEBPFGRPCStream(5 * time.Second)
		if err := m.Stop(); err != nil {
			t.Error(err)
		}
	}
	cfg, err := m.GetPortPolicyConfig()
	if want := state["port_policy_config"].(ebpf.PortPolicyConfigAPI); err != nil || cfg.DefaultIngress != want.DefaultIngress {
		t.Fatalf("the saved policy is not back: %+v (%v)", cfg, err)
	}
}

// labServer starts the pushing server of p on its first address.
func labServer(p *labNet, port int) string {
	p.t.Helper()
	addr := net.JoinHostPort(p.peerAddr.String(), strconv.Itoa(port))
	p.send("push %s", addr)
	p.expect("push-listening", 5*time.Second)
	return addr
}

// labFlow is a connection of client to server at dst, from src.
type labFlow struct {
	name           string
	client, server *labNet
	dst            string
	src            netip.Addr
}

func (f labFlow) open(t *testing.T) {
	t.Helper()
	f.client.send("hold %s %s", f.dst, f.src)
	if got := f.client.expect("hold ", 10*time.Second); got != "ok" {
		t.Fatalf("%s: connection: %s", f.name, got)
	}
	f.server.expect("push-accepted", 5*time.Second)
}

// transfer has the server send size bytes with command and returns what the
// client saw of it within wait; during runs meanwhile.
func (f labFlow) transfer(command string, size int, wait time.Duration, during func()) string {
	f.client.send("holdread %d %d", size, wait.Milliseconds())
	f.server.send(command, size)
	if during != nil {
		during()
	}
	return f.client.expect("holdread", wait+5*time.Second)
}

func (f labFlow) close() {
	f.server.send("forget")
	f.server.expect("forget", 5*time.Second)
}

// The connections of containers go on when the agent restarts under a default
// deny in both directions: a quiet one, whose server speaks first afterwards,
// and one in the middle of a transfer, also when the policy comes back late.
func TestVMScenarioContainerFlowsSurviveRestart(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	for _, upper := range []string{"none", "bridge", "bond"} {
		t.Run("member of "+upper, func(t *testing.T) {
			n := newLabNet(t)
			if upper != "none" {
				labUpper(t, n, upper)
			}
			ct := labContainer(t, n)
			labNAT(t, n, ct)
			web := labServer(n, labWebPort)
			labServer(ct, labWebPort)
			published := net.JoinHostPort(n.hostAddr.String(), strconv.Itoa(labPublishedPort))
			flows := []labFlow{
				{"download", ct, n, web, ct.peerAddr},
				{"published port", n, ct, published, n.peerAddr},
				{"download without translation", ct, n, web, ct.peerAddr2},
			}
			a := &labAgent{t: t, n: n}
			a.start(labRules(nil), nil)
			for _, f := range flows {
				t.Run(f.name, func(t *testing.T) {
					f.open(t)
					defer f.close()
					if got := f.transfer("pushbytes %d", labTailBytes, 10*time.Second, nil); got != "ok" {
						t.Fatalf("transfer before a restart: %s", got)
					}
					a.stop()
					a.start(labRules(nil), nil)
					if got := f.transfer("pushbytes %d", labTailBytes, 10*time.Second, nil); got != "ok" {
						t.Errorf("transfer after a restart: %s", got)
					}
					if got := f.transfer("stream %d 4000", labTailBytes, 15*time.Second, func() {
						time.Sleep(500 * time.Millisecond)
						a.stop()
						a.start(labRules(nil), func(*ebpf.Manager) { time.Sleep(1500 * time.Millisecond) })
					}); got != "ok" {
						t.Errorf("transfer through a restart: %s", got)
					}
				})
			}
		})
	}
}

// The connections of containers go on after an agent that was killed, too.
func TestVMScenarioContainerFlowsSurviveKill(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	ct := labContainer(t, n)
	labNAT(t, n, ct)
	web := labServer(n, labWebPort)
	labServer(ct, labWebPort)
	kill := startAgentChild(t, n, labPin(labRestartPin))
	flows := []labFlow{
		{"download", ct, n, web, ct.peerAddr},
		{"published port", n, ct, net.JoinHostPort(n.hostAddr.String(), strconv.Itoa(labPublishedPort)), n.peerAddr},
	}
	for _, f := range flows {
		f.open(t)
		defer f.close()
	}
	kill()
	a := &labAgent{t: t, n: n}
	a.start(labRules(nil), nil)
	defer a.stop()
	for _, f := range flows {
		if got := f.transfer("pushbytes %d", labTailBytes, 10*time.Second, nil); got != "ok" {
			t.Errorf("%s: transfer after the start: %s", f.name, got)
		}
	}
}

// A connection that the policy refuses does not outlive a restart, whenever it
// was opened. One that a client opened while no agent ran meets the policy in both
// directions, for the answers too.
func TestVMScenarioRestartKeepsThePolicy(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	ct := labContainer(t, n)
	labNAT(t, n, ct)
	web, other := labServer(n, labWebPort), labServer(n, 18999)
	container := labServer(ct, labWebPort)
	published := net.JoinHostPort(n.hostAddr.String(), strconv.Itoa(labPublishedPort))
	a := &labAgent{t: t, n: n}
	geo := func(country string) func(m *ebpf.Manager) {
		return func(m *ebpf.Manager) {
			t.Helper()
			if err := m.ApplyGeoRanges(ebpf.GeoModeAllow, []string{"ID"}, []netip.Prefix{netip.MustParsePrefix(country)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	withGeo := func() map[string]any {
		s := labRules(nil)
		cfg := s["config"].(ebpf.FullConfigAPI)
		cfg.Global.EnableGeoblock = true
		s["config"] = cfg
		return s
	}
	answers := func() map[string]any {
		return labRules(map[string]any{"port_policy_config": ebpf.PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"}})
	}
	blocked := labRules(map[string]any{"blocklist": []ebpf.BlocklistEntry{{IP: n.peerAddr2.String()}}})
	const (
		before  = "before the restart"
		without = "without an agent"
		during  = "before the policy"
	)
	for _, tc := range []struct {
		labFlow
		opened  string
		state   map[string]any
		between func(m *ebpf.Manager)
		size    int // of the transfer after the start; one segment shows that no answer leaves
		want    string
	}{
		{labFlow{"allowed port", n, ct, published, n.peerAddr}, before, labRules(nil), nil, 1000, "ok"},
		{labFlow{"allowed server", ct, n, web, ct.peerAddr}, before, labRules(nil), nil, 1000, "ok"},
		{labFlow{"refused port", n, ct, container, n.peerAddr}, before, labRules(nil), nil, 1000, "timeout"},
		{labFlow{"refused server", ct, n, other, ct.peerAddr}, before, labRules(nil), nil, 1000, "timeout"},
		{labFlow{"refused port, answers allowed", n, ct, container, n.peerAddr}, before, answers(), nil, labTailBytes, "timeout"},
		{labFlow{"blocked client", n, ct, published, n.peerAddr2}, before, blocked, nil, 1000, "timeout"},
		{labFlow{"allowed country", n, ct, published, n.peerAddr}, before, withGeo(), geo("198.18.0.0/15"), 1000, "ok"},
		{labFlow{"other country", n, ct, published, n.peerAddr}, before, withGeo(), geo("203.0.113.0/24"), 1000, "timeout"},
		{labFlow{"allowed port", n, ct, published, n.peerAddr}, without, labRules(nil), nil, 1000, "timeout"},
		{labFlow{"allowed port, answers allowed", n, ct, published, n.peerAddr}, without, answers(), nil, labTailBytes, "ok"},
		{labFlow{"allowed server", ct, n, web, ct.peerAddr}, without, labRules(nil), nil, 1000, "ok"},
		{labFlow{"refused port", n, ct, container, n.peerAddr}, without, labRules(nil), nil, 1000, "timeout"},
		{labFlow{"refused port, answers allowed", n, ct, container, n.peerAddr}, without, answers(), nil, labTailBytes, "timeout"},
		{labFlow{"refused server", ct, n, other, ct.peerAddr}, without, labRules(nil), nil, 1000, "timeout"},
		{labFlow{"allowed port", n, ct, published, n.peerAddr}, during, labRules(nil), nil, 1000, "ok"},
		{labFlow{"refused port", n, ct, container, n.peerAddr}, during, labRules(nil), nil, 1000, "timeout"},
		{labFlow{"refused server", ct, n, other, ct.peerAddr}, during, labRules(nil), nil, 1000, "timeout"},
	} {
		t.Run(tc.name+", opened "+tc.opened, func(t *testing.T) {
			switch tc.opened {
			case before:
				a.start(labOpen(), nil)
				tc.open(t)
				a.stop()
			case without:
				tc.open(t)
			}
			defer tc.close()
			a.start(tc.state, func(m *ebpf.Manager) {
				if tc.opened == during {
					tc.open(t)
				}
				if got := tc.transfer("pushbytes %d", 1000, 3*time.Second, nil); got != "ok" {
					t.Errorf("transfer before the policy: %s", got)
				}
				if tc.between != nil {
					tc.between(m)
				}
			})
			defer a.stop()
			if got := tc.transfer("pushbytes %d", tc.size, 3*time.Second, nil); got != tc.want {
				t.Errorf("transfer after the start: %s, want %s", got, tc.want)
			}
		})
	}
}

// Geo allow mode spares the connections that are open when it is set, and so does
// taking connections over once more while the agent runs, also after XDP was off.
func TestVMScenarioTakeOverSparesOpenSessions(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	ct := labContainer(t, n)
	labNAT(t, n, ct)
	labServer(ct, labWebPort)
	ln, err := net.Listen("tcp", netip.AddrPortFrom(n.hostAddr, labPublishedPort+1).String())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var session net.Conn // of the host
	state := labRules(nil)
	cfg := state["config"].(ebpf.FullConfigAPI)
	cfg.Global.EnableGeoblock = true
	state["config"] = cfg
	state["port_policies"] = append(state["port_policies"].([]ebpf.PortPolicyAPI),
		ebpf.PortPolicyAPI{Port: labPublishedPort + 1, Proto: "tcp", Direction: "ingress", Action: "allow"})
	for _, tc := range []struct {
		name string
		port uint16
		use  func(t *testing.T) string
	}{
		{"host", labPublishedPort + 1, func(*testing.T) string {
			n.send("holdread %d 5000", labTailBytes)
			_ = session.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = session.Write(make([]byte, labTailBytes)) // more than one window: the client has to answer
			return n.expect("holdread", 10*time.Second)
		}},
		{"container", labPublishedPort, func(t *testing.T) string {
			return labFlow{client: n, server: ct}.transfer("pushbytes %d", labTailBytes, 5*time.Second, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m *ebpf.Manager
			a := &labAgent{t: t, n: n}
			a.start(state, func(started *ebpf.Manager) { m = started })
			defer a.stop()
			open := func() string {
				n.send("hold %s %s", netip.AddrPortFrom(n.hostAddr, tc.port), n.peerAddr)
				return n.expect("hold ", 10*time.Second)
			}
			if got := open(); got != "ok" {
				t.Fatalf("connection: %s", got)
			}
			if tc.port == labPublishedPort {
				ct.expect("push-accepted", 5*time.Second)
				defer labFlow{server: ct}.close()
			} else {
				session = <-accepted
				defer session.Close()
			}
			if err := m.ApplyGeoRanges(ebpf.GeoModeAllow, []string{"ID"}, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}); err != nil {
				t.Fatal(err)
			}
			check := func(when string) {
				t.Helper()
				m.TakeOverForwarded(t.Context())
				if got := tc.use(t); got != "ok" {
					t.Errorf("the open connection %s: %s", when, got)
				}
				if got := open(); got != "timeout" {
					t.Errorf("a new connection from another country %s: %s, want timeout", when, got)
				}
			}
			check("in geo allow mode")
			(&recoveryLab{t: t, name: n.hostIf}).detachXDP()
			if got := tc.use(t); got != "ok" {
				t.Errorf("the open connection without XDP: %s", got)
			}
			if restored, err := m.Repair(); err != nil || !slices.Equal(restored, []string{ebpf.HookXDP}) {
				t.Fatalf("put back %q, %v", restored, err)
			}
			check("with XDP back")
		})
	}
}

// Without a control plane the firewall starts open. A connection of a container
// from before the restart goes on when the local API sets a default deny again.
func TestVMScenarioRestartWithoutControlPlane(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	ct := labContainer(t, n)
	labNAT(t, n, ct)
	labServer(ct, labWebPort)
	f := labFlow{"published port", n, ct, netip.AddrPortFrom(n.hostAddr, labPublishedPort).String(), n.peerAddr}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	api := ln.Addr().String()
	_ = ln.Close()
	dir, objects := t.TempDir(), os.Getenv("WAFIO_TEST_BPF_DIR")
	t.Setenv("WAFIO_FIREWALL_STATE_FILE", filepath.Join(dir, "saved.json"))
	cfg := agent.HostConfig{ListenAddr: api, LocalAPITokenFile: filepath.Join(dir, "token"),
		EBPFEnabled: true, EBPFInterface: n.hostIf, EBPFXDPMode: "skb", EBPFMapScale: "0.001",
		EBPFXDPObject: filepath.Join(objects, "wafio_xdp.o"), EBPFTCObject: filepath.Join(objects, "wafio_tc.o"),
		EBPFPinPath: fmt.Sprintf("/sys/fs/bpf/wafio-vmtest-%d-alone", os.Getpid())}
	t.Cleanup(func() { _ = os.RemoveAll(cfg.EBPFPinPath) })

	call := func(method, path string, body any) (int, error) {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		req, err := http.NewRequest(method, "http://"+api+path, bytes.NewReader(raw))
		if err != nil {
			return 0, err
		}
		token, _ := os.ReadFile(cfg.LocalAPITokenFile)
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		return resp.StatusCode, nil
	}
	rules := labRules(nil)
	start := func() (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- agent.RunHost(ctx, cfg) }()
		stop = sync.OnceFunc(func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
		t.Cleanup(stop)
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			status, err := call(http.MethodGet, "/healthz", nil)
			if status == http.StatusOK {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("the agent does not answer: status %d, %v", status, err)
			}
		}
		for _, step := range []struct {
			method, path, part string
		}{
			{http.MethodPut, "/api/ebpf/config", "config"},
			{http.MethodPost, "/api/ebpf/port-policies", "port_policies"},
			{http.MethodPut, "/api/ebpf/port-policies/config", "port_policy_config"},
		} {
			if status, err := call(step.method, step.path, rules[step.part]); status != http.StatusOK && status != http.StatusCreated {
				t.Fatalf("%s: status %d, %v", step.path, status, err)
			}
		}
		return stop
	}
	stop := start()
	f.open(t)
	defer f.close()
	stop()
	start()
	if got := f.transfer("pushbytes %d", labTailBytes, 10*time.Second, nil); got != "ok" {
		t.Errorf("transfer after the start: %s", got)
	}
}

// The policy decides about connections on which the container sends all the
// while, too: the client of a refused one is out, that of an allowed one goes on.
func TestVMScenarioRestartUnderStreams(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	const streams, restarts = 8, 2
	n := newLabNet(t)
	ct := labContainer(t, n)
	labNAT(t, n, ct)
	host6, container6 := labIPv6(t, n, ct)
	for _, addr := range []netip.Addr{ct.peerAddr, container6} {
		ct.send("pour %s", netip.AddrPortFrom(addr, labWebPort))
		ct.expect("pour-listening", 5*time.Second)
	}
	ipv4 := netip.AddrPortFrom(n.hostAddr, labPublishedPort)
	ipv6 := netip.AddrPortFrom(host6, labPublishedPort)
	answers := ebpf.PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"}
	refused := labRules(map[string]any{"port_policy_config": answers, "port_policies": []ebpf.PortPolicyAPI{{Port: 22, Proto: "tcp", Direction: "ingress", Action: "allow"}}})
	country := labRules(map[string]any{"port_policy_config": answers})
	cfg := country["config"].(ebpf.FullConfigAPI)
	cfg.Global.EnableGeoblock = true
	country["config"] = cfg
	a := &labAgent{t: t, n: n}
	for _, tc := range []struct {
		name    string
		dst     netip.AddrPort
		state   map[string]any
		country string // the only allowed one
		want    int
	}{
		{"allowed port", ipv4, labRules(nil), "", streams},
		{"allowed port, IPv6", ipv6, labRules(nil), "", streams},
		{"refused port", ipv4, refused, "", 0},
		{"refused port, IPv6", ipv6, refused, "", 0},
		{"other country", ipv4, country, "203.0.113.0/24", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := range restarts {
				a.start(labOpen(), nil)
				n.send("pull %s %d", tc.dst, streams)
				if got := n.expect("pull ", 10*time.Second); got != "ok" {
					t.Fatalf("connections: %s", got)
				}
				a.stop()
				a.start(tc.state, func(m *ebpf.Manager) {
					time.Sleep(200 * time.Millisecond)
					if tc.country == "" {
						return
					}
					if err := m.ApplyGeoRanges(ebpf.GeoModeAllow, []string{"ID"}, []netip.Prefix{netip.MustParsePrefix(tc.country)}); err != nil {
						t.Fatal(err)
					}
				})
				time.Sleep(500 * time.Millisecond) // what was on its way arrives
				got := 0
				for range 8 { // a segment lost on the way comes again after a second or more
					n.send("pulled 1000")
					if got = atoi(n.expect("pulled", 5*time.Second)); got >= tc.want {
						break
					}
				}
				if got != tc.want {
					t.Errorf("restart %d: %d of %d connections go on, want %d", i+1, got, streams, tc.want)
				}
				a.stop()
				n.send("letgo")
				n.expect("letgo", 5*time.Second)
			}
		})
	}
}

// ── the peer ────────────────────────────────────────────────────────────

// pour listens on addr and sends without a pause on every connection.
func (p *labPeer) pour(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		p.say("pour-error %v", err)
		return
	}
	p.say("pour-listening")
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for buf := make([]byte, 16<<10); ; {
				if _, err := c.Write(buf); err != nil {
					return
				}
			}
		}()
	}
}

// labPull is a connection of pull and how much came in.
type labPull struct {
	c   *net.TCPConn
	got atomic.Int64
}

// pull opens count connections to dst and reads all they send.
func (p *labPeer) pull(dst string, count int) {
	var err error
	for range count {
		var c net.Conn
		if c, err = net.DialTimeout("tcp", dst, 3*time.Second); err != nil {
			break
		}
		l := &labPull{c: c.(*net.TCPConn)}
		p.pulls = append(p.pulls, l)
		go func() {
			for buf := make([]byte, 64<<10); ; {
				size, err := l.c.Read(buf)
				if err != nil {
					return
				}
				l.got.Add(int64(size))
			}
		}()
	}
	p.did("pull", err)
}

// pulled reports how many connections of pull get data within ms.
func (p *labPeer) pulled(ms int) {
	before := make([]int64, len(p.pulls))
	for i, l := range p.pulls {
		before[i] = l.got.Load()
	}
	time.Sleep(time.Duration(ms) * time.Millisecond)
	going := 0
	for i, l := range p.pulls {
		if l.got.Load() != before[i] {
			going++
		}
	}
	p.say("pulled %d", going)
}

// letGo resets the connections of pull.
func (p *labPeer) letGo() {
	for _, l := range p.pulls {
		_ = l.c.SetLinger(0)
		_ = l.c.Close()
	}
	p.pulls = nil
	p.say("letgo")
}
