//go:build linux

package integration

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/wafio/wafio-agent-host/internal/ebpf"
)

// Real TCP connections under a default deny in one direction: what the two
// kernels and an application see when a connection ends, is refused or is lost.

const (
	labWebPort       = 18443
	labPublishedPort = 18080 // of the host, for labNAT
	labTailBytes     = 200 << 10
)

// denyFirewall starts the firewall on the pair with a default deny in one
// direction ("ingress" or "egress") or in both ("both").
func denyFirewall(t *testing.T, n *labNet, deny, tag string) *ebpf.Manager {
	t.Helper()
	m := startLabFirewall(t, n, ebpf.ComputeMapSizes(0.001, labCPUs(t)), tag)
	if err := m.UpdateGlobalConfig(ebpf.GlobalConfigAPI{Enabled: true, EnableConntrack: true}); err != nil {
		t.Fatal(err)
	}
	cfg := ebpf.PortPolicyConfigAPI{Enabled: true, DefaultIngress: "allow", DefaultEgress: "allow"}
	if deny != "egress" {
		cfg.DefaultIngress = "deny"
	}
	if deny != "ingress" {
		cfg.DefaultEgress = "deny"
	}
	if err := m.UpdatePortPolicyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	return m
}

// labContainer is a second pair whose peer reaches the peer of n through this
// host, as a container does. Forwarding is set on the two pairs only.
func labContainer(t *testing.T, n *labNet) *labNet {
	t.Helper()
	c := newLabPair(t, "wc", 19)
	for _, name := range []string{n.hostIf, c.hostIf} {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/forwarding", []byte("1"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	route := func(from *labNet, to netip.Addr) {
		from.send("route %s %s", netip.PrefixFrom(to, 24).Masked(), from.hostAddr)
		if err := from.expect("route", 5*time.Second); err != "ok" {
			t.Fatalf("route: %s", err)
		}
	}
	route(c, n.hostAddr)
	route(n, c.hostAddr)
	return c
}

// A client keeps using a connection this host no longer has, after a reboot or
// a moved address: the host's reset ends it at once under egress Deny All.
func TestVMScenarioLostConnectionIsReset(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	addr := net.JoinHostPort(n.hostAddr.String(), strconv.Itoa(labWebPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	n.send("hold %s", addr)
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if got := n.expect("hold ", 5*time.Second); got != "ok" {
		t.Fatalf("connection of the peer: %s", got)
	}
	if err := forgetConn(c); err != nil {
		t.Fatal(err)
	}
	denyFirewall(t, n, "egress", "lost")
	n.send("holdwrite")
	if got := n.expect("holdwrite", 10*time.Second); got != "reset" {
		t.Errorf("data on a connection the host lost: %s, want reset", got)
	}
}

// This host closed first and its socket is in TIME_WAIT when a client behind
// the same address translation takes the ports with an older sequence number:
// the ACK of that socket gets out under egress Deny All, and the client connects.
func TestVMScenarioTimeWaitPortsReused(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	addr := net.JoinHostPort(n.hostAddr.String(), strconv.Itoa(labWebPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	// An address no kernel holds, so that none answers for the raw client.
	client := n.hostAddr.As4()
	client[3] = 9
	host, err := netlink.LinkByName(n.hostIf)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex: host.Attrs().Index, State: netlink.NUD_PERMANENT, IP: client[:], HardwareAddr: n.peerMAC,
	}); err != nil {
		t.Fatal(err)
	}
	denyFirewall(t, n, "egress", "timewait")
	n.send("reuse %s %s", addr, netip.AddrFrom4(client))
	if got := n.expect("reuse", 30*time.Second); got != "closed=true ack=true synack=true" {
		t.Errorf("new connection on the ports of a TIME_WAIT socket: %s", got)
	}
}

// IPv6 works on the link in every mode for protocols without ports: each side
// finds the other with an empty neighbour table.
func TestVMScenarioIPv6Neighbours(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	const hostIP, peerIP = "fd57:4146::1", "fd57:4146::2"
	n := newLabNet(t)
	host, err := netlink.LinkByName(n.hostIf)
	if err != nil {
		t.Fatal(err)
	}
	if err := addAddr(host, hostIP+"/64"); err != nil {
		t.Skipf("no IPv6 on this kernel: %v", err)
	}
	n.send("addr %s/64", peerIP)
	if got := n.expect("addr", 5*time.Second); got != "ok" {
		t.Fatalf("address of the peer: %s", got)
	}
	web := net.JoinHostPort(hostIP, strconv.Itoa(labWebPort))
	server := net.JoinHostPort(peerIP, strconv.Itoa(labWebPort))
	serveLegit(t, web)
	n.send("push %s", server)
	n.expect("push-listening", 5*time.Second)
	m := denyFirewall(t, n, "both", "ipv6")
	for _, dir := range []string{"ingress", "egress"} {
		if err := m.AddPortPolicy(ebpf.PortPolicyAPI{Port: labWebPort, Proto: "tcp", Direction: dir, Action: "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	config := newestMap(t, "wafio_port_policy_config", cebpf.Array)
	for mode, name := range []string{"allow", "essential", "deny"} {
		t.Run(name, func(t *testing.T) {
			v := uint32(mode)
			if err := config.Put(uint32(0), ebpf.PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: 1, Pad: v | v<<8}); err != nil {
				t.Fatal(err)
			}
			flush := func() {
				t.Helper()
				flushNeigh(host)
				n.send("flushneigh")
				n.expect("flushneigh", 5*time.Second)
			}
			flush()
			n.send("probe %s %s", web, peerIP)
			if got := n.expect("probe", 10*time.Second); got != "ok" {
				t.Errorf("request of the peer: %s", got)
			}
			flush()
			if got := dialResult(server); got != "ok" {
				t.Errorf("connection to the peer: %s", got)
			}
		})
	}
}

// Under ingress Deny All a refused connection and one the server lost fail at
// once, for this host and for a container behind it.
func TestVMScenarioResetsReachClients(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	ct := labContainer(t, n)
	denyFirewall(t, n, "ingress", "resets")
	closed := net.JoinHostPort(n.peerAddr.String(), "18999")
	server := net.JoinHostPort(n.peerAddr.String(), strconv.Itoa(labWebPort))
	n.send("push %s", server)
	n.expect("push-listening", 5*time.Second)

	t.Run("host", func(t *testing.T) {
		if got := dialResult(closed); got != "refused" {
			t.Errorf("connection to a closed port: %s, want refused", got)
		}
		c, err := net.DialTimeout("tcp", server, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		n.expect("push-accepted", 5*time.Second)
		n.send("forget")
		n.expect("forget ok", 5*time.Second)
		if got := writeResult(c); got != "reset" {
			t.Errorf("data on a connection the server lost: %s, want reset", got)
		}
	})
	t.Run("container", func(t *testing.T) {
		ct.send("dial %s", closed)
		if got := ct.expect("dial", 10*time.Second); got != "refused" {
			t.Errorf("connection to a closed port: %s, want refused", got)
		}
		ct.send("hold %s", server)
		if got := ct.expect("hold ", 10*time.Second); got != "ok" {
			t.Fatalf("connection: %s", got)
		}
		n.expect("push-accepted", 5*time.Second)
		n.send("forget")
		n.expect("forget ok", 5*time.Second)
		ct.send("holdwrite")
		if got := ct.expect("holdwrite", 10*time.Second); got != "reset" {
			t.Errorf("data on a connection the server lost: %s, want reset", got)
		}
	})
}

// A client that ends its own direction first still gets the whole answer under
// ingress Deny All, on this host and in a container behind it.
func TestVMScenarioHalfClosedClientGetsAnswer(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	ct := labContainer(t, n)
	denyFirewall(t, n, "ingress", "halfclose")
	server := net.JoinHostPort(n.peerAddr.String(), strconv.Itoa(labWebPort))
	n.send("tail %s", server)
	n.expect("tail-listening", 5*time.Second)
	want := strconv.Itoa(labTailBytes)
	if got := halfClose(server); got != want {
		t.Errorf("host: %s bytes, want %s", got, want)
	}
	ct.send("halfclose %s", server)
	if got := ct.expect("halfclose", 15*time.Second); got != want {
		t.Errorf("container: %s bytes, want %s", got, want)
	}
}

// labNAT makes ct reachable the way a container runtime does: its first address
// leaves through n under the host's, and labPublishedPort of the host leads to
// its labWebPort. Its second address stays routed.
func labNAT(t *testing.T, n, ct *labNet) {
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
	if err := nft(fmt.Sprintf(`table ip wafio_lab {
	chain post {
		type nat hook postrouting priority 100;
		oifname %q ip saddr %s masquerade
	}
	chain pre {
		type nat hook prerouting priority -100;
		iifname %q tcp dport %d dnat to %s:%d
	}
}
`, n.hostIf, ct.peerAddr, n.hostIf, labPublishedPort, ct.peerAddr, labWebPort)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := nft("delete table ip wafio_lab\n"); err != nil {
			t.Error(err)
		}
	})
}

// The connections of containers go on when the agent restarts under a default
// deny in both directions: a quiet one, whose server speaks first afterwards,
// and one in the middle of a transfer.
func TestVMScenarioContainerFlowsSurviveRestart(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	ct := labContainer(t, n)
	labNAT(t, n, ct)
	start := func(tag string) *ebpf.Manager {
		m := denyFirewall(t, n, "both", tag)
		for _, p := range []ebpf.PortPolicyAPI{
			{Port: labWebPort, Proto: "tcp", Direction: "egress", Action: "allow"},
			{Port: labPublishedPort, Proto: "tcp", Direction: "ingress", Action: "allow"},
		} {
			if err := m.AddPortPolicy(p); err != nil {
				t.Fatal(err)
			}
		}
		return m
	}
	restart := func(m *ebpf.Manager, tag string) *ebpf.Manager {
		if err := m.Stop(); err != nil {
			t.Fatal(err)
		}
		return start(tag)
	}
	listen := func(p *labNet) string {
		addr := net.JoinHostPort(p.peerAddr.String(), strconv.Itoa(labWebPort))
		p.send("push %s", addr)
		p.expect("push-listening", 5*time.Second)
		return addr
	}
	web := listen(n)
	listen(ct)
	published := net.JoinHostPort(n.hostAddr.String(), strconv.Itoa(labPublishedPort))
	m := start("containers")
	for _, tc := range []struct {
		name           string
		client, server *labNet
		dst            string
		src            netip.Addr
	}{
		{"download", ct, n, web, ct.peerAddr},
		{"published port", n, ct, published, n.peerAddr},
		{"download without translation", ct, n, web, ct.peerAddr2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.client.send("hold %s %s", tc.dst, tc.src)
			if got := tc.client.expect("hold ", 10*time.Second); got != "ok" {
				t.Fatalf("connection: %s", got)
			}
			tc.server.expect("push-accepted", 5*time.Second)
			transfer := func(when, command string, during func()) {
				t.Helper()
				tc.client.send("holdread %d", labTailBytes)
				tc.server.send(command, labTailBytes)
				during()
				if got := tc.client.expect("holdread", 15*time.Second); got != "ok" {
					t.Errorf("transfer %s: %s", when, got)
				}
			}
			transfer("before a restart", "pushbytes %d", func() {})
			m = restart(m, "quiet")
			transfer("after a restart", "pushbytes %d", func() {})
			transfer("through a restart", "stream %d 4000", func() {
				time.Sleep(time.Second)
				m = restart(m, "busy")
			})
			tc.server.send("forget")
			tc.server.expect("forget", 5*time.Second)
		})
	}
}

// ── both sides ──────────────────────────────────────────────────────────

func netResult(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	}
	return err.Error()
}

func dialResult(dst string) string {
	c, err := net.DialTimeout("tcp", dst, 3*time.Second)
	if err == nil {
		_ = c.Close()
	}
	return netResult(err)
}

// writeResult sends data on c, waits for the other side and closes c.
func writeResult(c net.Conn) string {
	if c == nil {
		return "no connection"
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("data\n")); err != nil {
		return netResult(err)
	}
	_, err := c.Read(make([]byte, 16))
	return netResult(err)
}

// halfClose sends a request, ends its direction and returns how many bytes of
// the answer came.
func halfClose(dst string) string {
	c, err := net.DialTimeout("tcp", dst, 3*time.Second)
	if err != nil {
		return netResult(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		return netResult(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		return netResult(err)
	}
	got, _ := io.Copy(io.Discard, c)
	return strconv.FormatInt(got, 10)
}

// forgetConn closes the socket without a segment to the other side, as a
// reboot does.
func forgetConn(c net.Conn) error {
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		return err
	}
	var opt error
	if err := rc.Control(func(fd uintptr) {
		opt = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_REPAIR, 1)
	}); err != nil {
		return err
	}
	return errors.Join(opt, c.Close())
}

func addAddr(link netlink.Link, cidr string) error {
	a, err := netlink.ParseAddr(cidr)
	if err != nil {
		return err
	}
	if a.IP.To4() == nil {
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+link.Attrs().Name+"/disable_ipv6", []byte("0"), 0o644)
		a.Flags = unix.IFA_F_NODAD
	}
	return netlink.AddrAdd(link, a)
}

func addRoute(link netlink.Link, cidr, via string) error {
	_, dst, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	return netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst, Gw: net.ParseIP(via)})
}

func flushNeigh(link netlink.Link) {
	list, _ := netlink.NeighList(link.Attrs().Index, unix.AF_INET6)
	for i := range list {
		_ = netlink.NeighDel(&list[i])
	}
}

// ── the peer ────────────────────────────────────────────────────────────

func (p *labPeer) did(what string, err error) {
	p.say("%s %s", what, netResult(err))
}

// hold opens the connection of holdread and holdwrite, from src unless empty.
func (p *labPeer) hold(dst, src string) {
	d := net.Dialer{Timeout: 3 * time.Second}
	if src != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
	}
	c, err := d.Dial("tcp", dst)
	if err == nil {
		p.held = c
	}
	p.did("hold", err)
}

// holdRead waits for size bytes and sends nothing.
func (p *labPeer) holdRead(c net.Conn, size int) {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := io.CopyN(io.Discard, c, int64(size))
	p.did("holdread", err)
}

// stream sends size bytes on every connection of push, spread over ms.
func (p *labPeer) stream(size, ms int) {
	const parts = 100
	for range parts {
		p.pushNow(make([]byte, size/parts))
		time.Sleep(time.Duration(ms) * time.Millisecond / parts)
	}
}

// forget loses every connection of push.
func (p *labPeer) forget() {
	pushMu.Lock()
	defer pushMu.Unlock()
	var err error
	for _, c := range pushConns {
		err = errors.Join(err, forgetConn(c))
	}
	pushConns = nil
	p.did("forget", err)
}

// tail serves an answer of labTailBytes after the client ended its direction.
func (p *labPeer) tail(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		p.say("tail-error %v", err)
		return
	}
	p.say("tail-listening")
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = io.Copy(io.Discard, c)
			time.Sleep(200 * time.Millisecond)
			_, _ = c.Write(make([]byte, labTailBytes))
		}()
	}
}

// rawClient speaks TCP segment by segment from an address no kernel holds.
type rawClient struct {
	tx, rx       int
	src, dst     [4]byte
	sport, dport uint16
}

type segment struct {
	flags    byte
	seq, ack uint32
}

func newRawClient(src, dst netip.AddrPort) (*rawClient, error) {
	c := &rawClient{src: src.Addr().As4(), dst: dst.Addr().As4(), sport: src.Port(), dport: dst.Port()}
	var err error
	if c.tx, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW); err != nil {
		return nil, err
	}
	proto := binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, unix.ETH_P_IP))
	if c.rx, err = unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(proto)); err != nil {
		_ = unix.Close(c.tx)
		return nil, err
	}
	return c, unix.SetsockoptTimeval(c.rx, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100_000})
}

func (c *rawClient) close() {
	_ = unix.Close(c.tx)
	_ = unix.Close(c.rx)
}

func (c *rawClient) send(flags byte, seq, ack uint32) {
	b := rawTCP(c.src, c.dst, c.sport, c.dport, flags)
	binary.BigEndian.PutUint32(b[24:28], seq)
	binary.BigEndian.PutUint32(b[28:32], ack)
	sum := uint32(unix.IPPROTO_TCP + 20)
	for i := 12; i < 40; i += 2 { // addresses and TCP header
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	sum = sum>>16 + sum&0xffff
	sum += sum >> 16
	binary.BigEndian.PutUint16(b[36:38], ^uint16(sum))
	_ = unix.Sendto(c.tx, b, 0, &unix.SockaddrInet4{Addr: c.dst})
}

// expect returns the next segment whose flags among SYN, FIN, RST and ACK are
// these, or false after wait.
func (c *rawClient) expect(flags byte, wait time.Duration) (segment, bool) {
	buf := make([]byte, 2048)
	for end := time.Now().Add(wait); time.Now().Before(end); {
		k, _, err := unix.Recvfrom(c.rx, buf, 0)
		if err != nil || k < 40 || buf[0] != 0x45 || buf[9] != unix.IPPROTO_TCP ||
			[4]byte(buf[12:16]) != c.dst || [4]byte(buf[16:20]) != c.src ||
			binary.BigEndian.Uint16(buf[22:24]) != c.sport || buf[33]&0x17 != flags {
			continue
		}
		return segment{buf[33], binary.BigEndian.Uint32(buf[24:28]), binary.BigEndian.Uint32(buf[28:32])}, true
	}
	return segment{}, false
}

// reuse has a connection from src that the server closes first, then opens one
// from the same port with an older sequence number, as another client behind
// one address does: the server's TIME_WAIT socket answers with an ACK, the
// client resets it, and its next SYN gets a SYN-ACK.
func (p *labPeer) reuse(dst, src string) {
	c, err := newRawClient(netip.AddrPortFrom(netip.MustParseAddr(src), 40000), netip.MustParseAddrPort(dst))
	if err != nil {
		p.say("reuse %v", err)
		return
	}
	defer c.close()
	const syn, fin, rst, ack = 0x02, 0x01, 0x04, 0x10
	const seq = uint32(1 << 24)
	var closed bool
	c.send(syn, seq, 0)
	if sa, ok := c.expect(syn|ack, 3*time.Second); ok {
		c.send(ack, seq+1, sa.seq+1)
		if f, ok := c.expect(fin|ack, 3*time.Second); ok {
			c.send(fin|ack, seq+1, f.seq+1)
			_, closed = c.expect(ack, 3*time.Second)
		}
	}
	c.send(syn, seq-100_000, 0)
	a, acked := c.expect(ack, 2*time.Second)
	if acked {
		c.send(rst, a.ack, 0)
	}
	c.send(syn, seq-100_000, 0)
	_, opened := c.expect(syn|ack, 3*time.Second)
	p.say("reuse closed=%v ack=%v synack=%v", closed, acked, opened)
}
