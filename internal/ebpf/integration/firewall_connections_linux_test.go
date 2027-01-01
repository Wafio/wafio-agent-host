//go:build linux

package integration

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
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
	labWebPort   = 18443
	labTailBytes = 200 << 10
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
	for _, name := range []string{n.upperIf, c.upperIf} {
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

// The packet limit spares a client from the first answer of the server to its
// data, on the host and in a container, under a default deny in both directions
// and under SYN pressure, and the answers to a container's own connection.
func TestVMScenarioAcceptedConnections(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	ct := labContainer(t, n)
	labNAT(t, n, ct)
	web := labServer(n, labWebPort)
	labServer(ct, labWebPort)
	local := net.JoinHostPort(n.hostAddr.String(), "22") // labRules allows it
	ln, err := net.Listen("tcp", local)                  // the kernel takes the data, nobody reads it
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	published := net.JoinHostPort(n.hostAddr.String(), strconv.Itoa(labPublishedPort))

	cfg := ebpf.DefaultFullConfigAPI()
	cfg.Global = ebpf.GlobalConfigAPI{Enabled: true, EnableConntrack: true, EnableSynflood: true, EnableRatelimit: true}
	cfg.Rate = ebpf.RateConfigAPI{WindowMs: 1000, MaxPPS: 20, MaxSynPPS: 1000, SynPressurePPS: 100, DropOnLimit: true}
	var m *ebpf.Manager
	a := &labAgent{t: t, n: n}
	a.start(labRules(map[string]any{"config": cfg}), func(started *ebpf.Manager) { m = started })
	defer a.stop()

	for _, dst := range []string{local, published} {
		n.send("hold %s %s", dst, n.peerAddr)
		if got := n.expect("hold ", 10*time.Second); got != "ok" {
			t.Fatalf("connection to %s: %s", dst, got)
		}
		n.send("flood syn %s 5000 5000 0", dst)
		n.send("holdsend 100")
		if got := n.expect("holdsend", 10*time.Second); got != "ok" {
			t.Errorf("upload to %s: %s", dst, got)
		}
		n.expect("flood sent=", 10*time.Second)
	}
	download := labFlow{"download", ct, n, web, ct.peerAddr}
	download.open(t)
	if got := download.transfer("pushbytes %d", labTailBytes, 10*time.Second, nil); got != "ok" {
		t.Errorf("download of the container: %s", got)
	}
	metrics, err := m.ReadMetrics()
	if err != nil {
		t.Fatal(err)
	}
	if metrics.RatelimitedPackets != 0 || metrics.SynPressureDrops == 0 {
		t.Errorf("%d packets over the limit, want none; %d SYNs dropped under pressure, want some",
			metrics.RatelimitedPackets, metrics.SynPressureDrops)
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

// holdRead waits at most ms for size bytes and sends nothing.
func (p *labPeer) holdRead(c net.Conn, size, ms int) {
	_ = c.SetReadDeadline(time.Now().Add(time.Duration(ms) * time.Millisecond))
	_, err := io.CopyN(io.Discard, c, int64(size))
	p.did("holdread", err)
}

// holdSend writes count segments, one every 10 ms.
func holdSend(c net.Conn, count int) (err error) {
	for range count {
		_, e := c.Write([]byte("x"))
		err = errors.Join(err, e)
		time.Sleep(10 * time.Millisecond)
	}
	return err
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

// A jail entry of the jail-push token cuts what the jailed address starts, not
// the answers to what this host starts to it, as to a resolver or a database.
// An entry of the full token cuts both.
func TestVMScenarioJailPushSparesAnswers(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	n := newLabNet(t)
	peer := n.peerAddr.String()
	web := net.JoinHostPort(n.hostAddr.String(), strconv.Itoa(labWebPort))
	database := net.JoinHostPort(peer, strconv.Itoa(labWebPort))
	resolver := net.JoinHostPort(peer, "53")
	serveLegit(t, web)
	n.send("push %s", database)
	n.expect("push-listening", 5*time.Second)
	n.send("udpserve %s", resolver)
	n.expect("udpserve-listening", 5*time.Second)
	m := startLabFirewall(t, n, ebpf.ComputeMapSizes(0.001, labCPUs(t)), "jailpush")
	if err := m.UpdateGlobalConfig(ebpf.GlobalConfigAPI{Enabled: true, EnableConntrack: true}); err != nil {
		t.Fatal(err)
	}
	open, err := net.DialTimeout("tcp", database, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	n.expect("push-accepted", 5*time.Second)

	probe := func(src netip.Addr, want string) {
		t.Helper()
		n.send("probe %s %s", web, src)
		if got := n.expect("probe", 10*time.Second); got != want {
			t.Errorf("request of %s: %s, want %s", src, got, want)
		}
	}
	probe(n.peerAddr, "ok")
	if err := m.PushToJail(peer, time.Hour); err != nil {
		t.Fatal(err)
	}
	probe(n.peerAddr, "fail")
	probe(n.peerAddr2, "ok")
	n.send("pushnow")
	_ = open.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 5)
	if _, err := io.ReadFull(open, got); err != nil || string(got) != "push\n" {
		t.Errorf("data of the database on an open connection: %q %v", got, err)
	}
	if got := dialResult(database); got != "ok" {
		t.Errorf("new connection to the database: %s", got)
	}
	if !askUDP(resolver) {
		t.Error("no answer of the resolver")
	}

	if err := m.AddToJail(peer, time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := dialResult(database); got == "ok" {
		t.Error("connection to an address jailed with the full token")
	}
	if askUDP(resolver) {
		t.Error("answer of an address jailed with the full token")
	}
}

// askUDP sends one datagram and waits for "pong".
func askUDP(addr string) bool {
	c, err := net.Dial("udp", addr)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		return false
	}
	buf := make([]byte, 5)
	m, err := c.Read(buf)
	return err == nil && string(buf[:m]) == "pong\n"
}
