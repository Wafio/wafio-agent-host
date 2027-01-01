//go:build linux

package ebpf

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// ctMessage is a connection as ctnetlink sends it.
func ctMessage(orig, reply [2]string, proto, state byte, status uint32) []byte {
	nested := func(typ int, children ...*nl.RtAttr) *nl.RtAttr {
		a := nl.NewRtAttr(typ|int(nl.NLA_F_NESTED), nil)
		for _, c := range children {
			a.AddChild(c)
		}
		return a
	}
	tuple := func(typ int, ends [2]string) *nl.RtAttr {
		src, dst := netip.MustParseAddrPort(ends[0]), netip.MustParseAddrPort(ends[1])
		from, to := nl.CTA_IP_V4_SRC, nl.CTA_IP_V4_DST
		if src.Addr().Is6() {
			from, to = nl.CTA_IP_V6_SRC, nl.CTA_IP_V6_DST
		}
		return nested(typ,
			nested(nl.CTA_TUPLE_IP, nl.NewRtAttr(from, src.Addr().AsSlice()), nl.NewRtAttr(to, dst.Addr().AsSlice())),
			nested(nl.CTA_TUPLE_PROTO, nl.NewRtAttr(nl.CTA_PROTO_NUM, []byte{proto}),
				nl.NewRtAttr(nl.CTA_PROTO_SRC_PORT, binary.BigEndian.AppendUint16(nil, src.Port())),
				nl.NewRtAttr(nl.CTA_PROTO_DST_PORT, binary.BigEndian.AppendUint16(nil, dst.Port()))))
	}
	msg := []byte{unix.AF_INET, 0, 0, 0}
	if netip.MustParseAddrPort(orig[0]).Addr().Is6() {
		msg[0] = unix.AF_INET6
	}
	for _, a := range []*nl.RtAttr{
		tuple(nl.CTA_TUPLE_ORIG, orig), tuple(nl.CTA_TUPLE_REPLY, reply),
		nl.NewRtAttr(nl.CTA_STATUS, binary.BigEndian.AppendUint32(nil, status)),
		nested(nl.CTA_PROTOINFO, nested(nl.CTA_PROTOINFO_TCP, nl.NewRtAttr(nl.CTA_PROTOINFO_TCP_STATE, []byte{state}))),
	} {
		msg = append(msg, a.Serialize()...)
	}
	return msg
}

// Only a TCP connection that both sides use counts: a packet nobody answered
// makes no connection, whatever state the kernel gives it.
func TestParseCTFlowTakesConfirmedTCP(t *testing.T) {
	orig, reply := [2]string{"172.17.0.2:40000", "203.0.113.9:443"}, [2]string{"203.0.113.9:443", "198.51.100.1:50000"}
	for _, tc := range []struct {
		name         string
		proto, state byte
		status       uint32
		ok, closing  bool
	}{
		{"established", 6, 3, 0x18e, true, false},
		{"one side closed", 6, 4, 0x18e, true, true},
		{"close wait", 6, 5, 0x18e, true, true},
		{"never answered", 6, 3, 0x188, false, false},
		{"answered once", 6, 3, 0x18a, false, false},
		{"handshake", 6, 2, 0x18a, false, false},
		{"time wait", 6, 7, 0x18e, false, false},
		{"udp", 17, 3, 0x18e, false, false},
	} {
		f, ok := parseCTFlow(ctMessage(orig, reply, tc.proto, tc.state, tc.status))
		if ok != tc.ok || f.closing != tc.closing && ok {
			t.Errorf("%s: ok %v closing %v, want %v %v", tc.name, ok, f.closing, tc.ok, tc.closing)
		}
	}
	msg := ctMessage(orig, reply, 6, 3, 0x18e)
	for n := range msg {
		if _, ok := parseCTFlow(msg[:n]); ok {
			t.Errorf("message cut at byte %d of %d taken", n, len(msg))
		}
	}
}

// What the programs would hold for a forwarded connection depends on which of
// its two sides is behind the interface with the firewall.
func TestForwardedFlowEntries(t *testing.T) {
	const wan, lan = 2, 5
	route := func(ip IPKey) ctRoute {
		switch a := ip.ToIP(); {
		case a.Equal(net.ParseIP("198.51.100.1")) || a.Equal(net.ParseIP("2001:db8::1")):
			return ctRoute{1, true}
		case a.IsPrivate():
			return ctRoute{lan, false}
		}
		return ctRoute{wan, false}
	}
	key := func(src, dst string) ConnKey {
		s, d := netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst)
		return connKey4(s.Addr().String(), d.Addr().String(), s.Port(), d.Port())
	}
	const in = ConnVerified | ConnHostAcked
	for _, tc := range []struct {
		name        string
		orig, reply [2]string
		want        []ctEntry
	}{
		{"container behind the host address", [2]string{"172.17.0.2:40000", "203.0.113.9:443"}, [2]string{"203.0.113.9:443", "198.51.100.1:50000"},
			[]ctEntry{{key("198.51.100.1:50000", "203.0.113.9:443"), ConnOutbound}}},
		{"published port", [2]string{"203.0.113.9:40000", "198.51.100.1:8080"}, [2]string{"172.17.0.2:80", "203.0.113.9:40000"},
			[]ctEntry{{key("203.0.113.9:40000", "198.51.100.1:8080"), in}}},
		{"routed guest, out", [2]string{"[fd00::2]:40000", "[2001:db8::9]:443"}, [2]string{"[2001:db8::9]:443", "[fd00::2]:40000"},
			[]ctEntry{{key("[fd00::2]:40000", "[2001:db8::9]:443"), ConnOutbound}}},
		{"routed guest, in", [2]string{"[2001:db8::9]:40000", "[fd00::2]:80"}, [2]string{"[fd00::2]:80", "[2001:db8::9]:40000"},
			[]ctEntry{{key("[2001:db8::9]:40000", "[fd00::2]:80"), in}}},
		{"port redirected on this host", [2]string{"203.0.113.9:40000", "198.51.100.1:80"}, [2]string{"198.51.100.1:8080", "203.0.113.9:40000"},
			[]ctEntry{{key("203.0.113.9:40000", "198.51.100.1:80"), in}}},
		{"in and out through the interface", [2]string{"203.0.113.9:40000", "198.51.100.1:80"}, [2]string{"203.0.113.77:80", "198.51.100.1:50000"},
			[]ctEntry{{key("198.51.100.1:50000", "203.0.113.77:80"), ConnOutbound}, {key("203.0.113.9:40000", "198.51.100.1:80"), in}}},
		{"router on one interface", [2]string{"203.0.113.9:40000", "203.0.113.77:80"}, [2]string{"203.0.113.77:80", "203.0.113.9:40000"},
			[]ctEntry{{key("203.0.113.9:40000", "203.0.113.77:80"), ConnOutbound}}},
		{"accepted by this host", [2]string{"203.0.113.9:40000", "198.51.100.1:22"}, [2]string{"198.51.100.1:22", "203.0.113.9:40000"}, nil},
		{"opened by this host", [2]string{"198.51.100.1:40000", "203.0.113.9:443"}, [2]string{"203.0.113.9:443", "198.51.100.1:40000"}, nil},
		{"between two containers", [2]string{"172.17.0.3:40000", "198.51.100.1:8080"}, [2]string{"172.17.0.2:80", "172.17.0.1:40000"}, nil},
	} {
		f, ok := parseCTFlow(ctMessage(tc.orig, tc.reply, 6, 3, 0x18e))
		if !ok {
			t.Errorf("%s: not taken", tc.name)
			continue
		}
		if got := f.entries(map[int]bool{wan: true}, route); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: entries %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// ctHost moves the test into a network namespace of its own: a bridge over the
// interface wan with the host's addresses and default routes, and a container
// network. It returns the index of wan and what adds a connection to the kernel's
// table.
func ctHost(t *testing.T) (wan int, add func(orig, reply [2]string, state byte)) {
	t.Helper()
	runtime.LockOSThread() // for good: the thread stays in the namespace
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	link := func(l netlink.Link, addrs ...string) int {
		t.Helper()
		must(netlink.LinkAdd(l))
		for _, a := range addrs {
			addr, err := netlink.ParseAddr(a)
			must(err)
			addr.Flags = unix.IFA_F_NODAD
			must(netlink.AddrAdd(l, addr))
		}
		must(netlink.LinkSetUp(l))
		return l.Attrs().Index
	}
	bridge := link(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br"}}, "198.51.100.1/24", "2001:db8::1/64")
	wan = link(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wan", MasterIndex: bridge}})
	link(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "lan"}}, "172.17.0.1/16", "fd00::1/64")
	for _, gw := range []string{"198.51.100.254", "2001:db8::fe"} {
		must(netlink.RouteAdd(&netlink.Route{LinkIndex: bridge, Gw: net.ParseIP(gw)}))
	}
	return wan, func(orig, reply [2]string, state byte) {
		t.Helper()
		req := nl.NewNetlinkRequest(int(netlink.ConntrackTable)<<8|nl.IPCTNL_MSG_CT_NEW, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
		msg := ctMessage(orig, reply, 6, state, 0x0e)
		req.AddRawData(append(msg, nl.NewRtAttr(nl.CTA_TIMEOUT, binary.BigEndian.AppendUint32(nil, 600)).Serialize()...))
		_, err := req.Execute(unix.NETLINK_NETFILTER, 0)
		must(err)
	}
}

// After a restart the firewall holds the forwarded connections that its policy
// would let open, and no other.
func TestKernelTakeOverForwarded(t *testing.T) {
	xdp, tc := packetPair(t)
	m := flowPolicyManager(t, xdp, tc)
	var logs strings.Builder
	m.log.SetOutput(&logs)
	wan, add := ctHost(t)
	m.ifIndex = wan

	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
	putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: 1})
	putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: 8080, Proto: protoTCP, Direction: PortDirIngress}, PortPolicyVal{})
	putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: 443, Proto: protoTCP, Direction: PortDirEgress}, PortPolicyVal{})
	putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: 443, Proto: protoUDP, Direction: PortDirEgress}, PortPolicyVal{})
	putListEntry(t, xdp, false, "203.0.113.66")

	key := func(src, dst string) ConnKey {
		s, d := netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst)
		return connKey4(s.Addr().String(), d.Addr().String(), s.Port(), d.Port())
	}
	const in = ConnVerified | ConnHostAcked
	earlier := pinEarlierConnections(t, m)
	type want struct {
		what  string
		key   ConnKey
		state uint32 // of the entry; 9 for none
		mark  uint32
	}
	var wants []want
	expect := func(what string, k ConnKey, state, mark uint32) {
		wants = append(wants, want{what, k, state, mark})
	}
	const none, refused = 9, 8
	client := func(what, from, port string, ctState byte, state uint32) ConnKey {
		add([2]string{from, "198.51.100.1:" + port}, [2]string{"172.17.0.2:80", from}, ctState)
		k := key(from, "198.51.100.1:"+port)
		mark := uint32(in)
		if state == refused {
			state, mark = 1, 0
		}
		expect(what, k, state, mark)
		if err := earlier.Put(k, ConnVal{TCPState: 1, FlagsSeen: ConnVerified | 0x12}); err != nil {
			t.Fatal(err)
		}
		return k
	}
	client("published port", "203.0.113.9:40000", "8080", 3, 1)
	client("published port, client closing", "203.0.113.9:40001", "8080", 5, 2)
	client("port the policy refuses", "203.0.113.9:40002", "5555", 3, refused)
	client("port the policy refuses, answers may leave", "203.0.113.9:443", "5556", 3, refused)
	client("blocked client", "203.0.113.66:40003", "8080", 3, refused)
	for i, v := range []*ConnVal{nil, {TCPState: 1, FlagsSeen: 0x12}, {TCPState: 1, FlagsSeen: ConnVerified | ConnReply | 0x12},
		{TCPState: 1, FlagsSeen: ConnOutbound | 0x10}, {LastSeenNs: neverFresh, TCPState: 1},
		{LastSeenNs: neverFresh, TCPState: 1, FlagsSeen: ConnVerified}} {
		k := client(fmt.Sprintf("connection the firewall did not accept, %d", i), fmt.Sprintf("203.0.113.11:%d", 40000+i), "8080", 3, none)
		if err := earlier.Delete(k); err != nil {
			t.Fatal(err)
		}
		if v != nil {
			if err := earlier.Put(k, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	fresh := client("connection accepted since the attach", "203.0.113.12:40000", "8080", 3, 1)
	if err := earlier.Delete(fresh); err != nil {
		t.Fatal(err)
	}
	add([2]string{"172.17.0.2:41000", "203.0.113.9:443"}, [2]string{"203.0.113.9:443", "198.51.100.1:41000"}, 3)
	expect("download", key("198.51.100.1:41000", "203.0.113.9:443"), 1, ConnOutbound)
	add([2]string{"172.17.0.2:41001", "203.0.113.9:25"}, [2]string{"203.0.113.9:25", "198.51.100.1:41001"}, 3)
	expect("server port the policy refuses", key("198.51.100.1:41001", "203.0.113.9:25"), none, 0)
	add([2]string{"[2001:db8:9::9]:40000", "[fd00::2]:8080"}, [2]string{"[fd00::2]:8080", "[2001:db8:9::9]:40000"}, 3)
	guest := key("[2001:db8:9::9]:40000", "[fd00::2]:8080")
	expect("routed IPv6 guest", guest, 1, in)
	if err := earlier.Put(guest, ConnVal{TCPState: 1, FlagsSeen: ConnVerified}); err != nil {
		t.Fatal(err)
	}

	// What the programs wrote between the attach and the policy.
	wrote := func(k ConnKey, v ConnVal) {
		v.LastSeenNs = monoNow(t)
		putPacketMap(t, xdp, mapConntrack, k, v)
	}
	wrote(fresh, ConnVal{TCPState: 1, FlagsSeen: in})
	live := client("connection with an entry", "203.0.113.9:40004", "8080", 3, 2)
	wrote(live, ConnVal{TCPState: 2, Packets: 7, FlagsSeen: in})
	replaced := client("connection with an entry marked as replies", "203.0.113.9:40006", "8080", 3, 1)
	wrote(replaced, ConnVal{TCPState: 1, FlagsSeen: in | ConnReply})
	unproven := client("connection whose client came first", "203.0.113.9:40007", "8080", 3, 1)
	wrote(unproven, ConnVal{TCPState: 1, FlagsSeen: ConnReply | 0x10})
	crossed := client("refused connection taken for one of the host", "203.0.113.10:443", "5557", 3, refused)
	wrote(crossed, ConnVal{TCPState: 1, FlagsSeen: in | ConnReply})
	wrote(reverseKey(crossed), ConnVal{TCPState: 1, FlagsSeen: ConnOutbound | 0x10})
	expect("answers of the refused connection", reverseKey(crossed), none, 0)
	turned := client("connection whose answer came first", "203.0.113.9:40005", "8080", 3, 1)
	wrote(reverseKey(turned), ConnVal{TCPState: 1, FlagsSeen: ConnOutbound | 0x10})
	expect("answer taken for a new connection", reverseKey(turned), none, 0)
	late := key("203.0.113.9:443", "198.51.100.1:5558")
	for _, e := range []struct {
		what  string
		k     ConnKey
		mark  uint32
		state uint32
	}{
		{"opened before the policy, refused", key("203.0.113.9:40010", "198.51.100.1:5555"), 0x02, none},
		{"opened before the policy, admitted", key("203.0.113.9:40011", "198.51.100.1:8080"), in | 0x02, 1},
		{"open before the attach", key("203.0.113.9:40012", "198.51.100.1:5555"), in | 0x10, 1},
		{"opened by the host before the policy, refused", key("198.51.100.1:40013", "203.0.113.9:25"), ConnOutbound | 0x02, none},
		{"opened by the host before the attach, refused", key("198.51.100.1:40016", "203.0.113.9:25"), ConnOutbound | 0x10, none},
		{"opened by the host before the policy, admitted", key("198.51.100.1:40014", "203.0.113.9:443"), ConnOutbound | 0x02, 1},
		{"answers of a connection of the host", key("203.0.113.9:443", "198.51.100.1:40014"), ConnReply | 0x12, 1},
	} {
		wrote(e.k, ConnVal{TCPState: 1, FlagsSeen: e.mark})
		expect(e.what, e.k, e.state, e.mark)
	}
	wrote(late, ConnVal{TCPState: 1, FlagsSeen: ConnVerified | 0x02})
	expect("opened before the policy, refused, answers may leave", late, 1, 0)
	asked := key("203.0.113.9:443", "198.51.100.1:5559")
	wrote(asked, ConnVal{FlagsSeen: 0x02})
	expect("asked for before the policy, refused, answers may leave", asked, none, 0)
	udps := map[string]*ConnKey{}
	for _, port := range []string{"40015", "443"} { // egress is open to 443
		udp := key("203.0.113.9:"+port, "198.51.100.1:5555")
		udp.Proto = protoUDP
		udps["refused, from "+port] = &udp
		putPacketMap(t, xdp, mapConntrackIn, udp, ConnVal{LastSeenNs: monoNow(t)})
	}
	udp := key("203.0.113.9:40016", "198.51.100.1:5353")
	udp.Proto = protoUDP
	udps["admitted"] = &udp
	putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: 5353, Proto: protoUDP, Direction: PortDirIngress}, PortPolicyVal{})
	putPacketMap(t, xdp, mapConntrackIn, udp, ConnVal{LastSeenNs: monoNow(t)})

	// Nothing is read from a kernel that has no table.
	path, limit := ctCountPath, takeoverLimit
	t.Cleanup(func() { ctCountPath, takeoverLimit = path, limit })
	ctCountPath = filepath.Join(t.TempDir(), "none")
	m.TakeOverForwarded(t.Context())
	if flowEntry(t, xdp, wants[0].key) != nil || logs.Len() != 0 {
		t.Errorf("without a table: %q", logs.String())
	}
	ctCountPath = path

	// A table that takes too long, which ends the reading, and one that cannot be
	// read are reported.
	takeoverLimit = time.Nanosecond
	m.TakeOverForwarded(t.Context())
	if !strings.Contains(logs.String(), "took longer than 1ns") || flowEntry(t, xdp, wants[0].key) != nil {
		t.Errorf("past the time limit: %q", logs.String())
	}
	takeoverLimit = limit
	logs.Reset()
	withoutNetAdmin(t, func() { m.TakeOverForwarded(t.Context()) })
	if !strings.Contains(logs.String(), "WARN: ") || !strings.Contains(logs.String(), "operation not permitted") {
		t.Errorf("table not readable: %q", logs.String())
	}

	// Each step reports a policy it cannot read.
	policy, err := m.portPolicyCfgMap.Clone()
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.Close(); err != nil {
		t.Fatal(err)
	}
	m.portPolicyCfgMap, policy = policy, m.portPolicyCfgMap
	for step, err := range map[string]error{"clean-up": m.dropRefused(earlier, new(refusedClients)), "copy": m.copyForwarded(t.Context(), earlier, new(refusedClients))} {
		if err == nil || !strings.Contains(err.Error(), "read the port policy config") {
			t.Errorf("%s without a readable policy: %v", step, err)
		}
	}
	m.portPolicyCfgMap = policy

	// Each start above left its own table.
	repin(t, m, earlier)
	logs.Reset()
	m.TakeOverForwarded(t.Context())
	if !strings.Contains(logs.String(), "took over 7 forwarded connections") || !strings.Contains(logs.String(), "5 refused") ||
		!strings.Contains(logs.String(), "6 the firewall did not see open") || strings.Contains(logs.String(), "WARN") {
		t.Errorf("log: %q", logs.String())
	}
	for _, w := range wants {
		v := flowEntry(t, xdp, w.key)
		switch {
		case w.state == none:
			if v != nil {
				t.Errorf("%s: entry %+v, want none", w.what, *v)
			}
		case v == nil:
			t.Errorf("%s: no entry", w.what)
		case v.TCPState != w.state || v.FlagsSeen != w.mark:
			t.Errorf("%s: entry %+v, want state %d and marks %#x", w.what, *v, w.state, w.mark)
		}
	}
	for what, k := range udps {
		if got := xdp.Maps[mapConntrackIn].Lookup(k, &ConnVal{}) == nil; got != (what == "admitted") {
			t.Errorf("UDP before the policy, %s: entry %v", what, got)
		}
	}
	if v := flowEntry(t, xdp, live); v == nil || v.Packets != 7 {
		t.Errorf("the entry of a live connection was replaced: %+v", v)
	}
	if v := flowEntry(t, xdp, late); v == nil || v.LastSeenNs != neverFresh || v.FirstSeenNs == 0 {
		t.Errorf("the entry of a refused connection can be fresh, or older than geo allow mode: %+v", v)
	}
	// The next start finds this table.
	next, err := m.earlierConnections()
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	_, hasLive := acceptedEntry(next, live)
	_, hasLate := acceptedEntry(next, late)
	if !hasLive || hasLate {
		t.Error("the table for the next start does not hold what this one accepted")
	}
}

// A restart makes no accepted connection younger or more open than it was: the
// answers of one that is over still meet the egress policy.
func TestKernelTakeOverKeepsAge(t *testing.T) {
	xdp, tc := packetPair(t)
	m := flowPolicyManager(t, xdp, tc)
	m.log.SetOutput(io.Discard)
	wan, add := ctHost(t)
	m.ifIndex = wan
	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
	putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: 1})
	putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: 8080, Proto: protoTCP, Direction: PortDirIngress}, PortPolicyVal{})
	earlier := pinEarlierConnections(t, m)

	const second = 1_000_000_000
	now := monoNow(t)
	for i, c := range []struct {
		what    string
		ago     uint64 // since its last packet
		state   uint32
		ctState byte // of the kernel's table
		want    uint32
		goesOn  bool
	}{
		{"open, quiet for an hour", min(3600*second, now-1), 1, 3, 1, true},
		{"open, quiet for five days", 432010 * second, 1, 3, 1, false},
		{"closing", second, 2, 5, 2, true},
		{"closing since the last packet", second, 1, 5, 2, true},
		{"closed", 310 * second, 2, 3, 2, false},
		{"closed, open in the kernel's table until now", 310 * second, 1, 5, 2, false},
		{"reset", 310 * second, 3, 5, 3, false},
	} {
		port := uint16(40000 + i)
		client := fmt.Sprintf("203.0.113.9:%d", port)
		k := connKey4("203.0.113.9", "198.51.100.1", port, 8080)
		// Before the boot the difference wraps to a time that is not fresh either.
		was := ConnVal{LastSeenNs: now - c.ago, TCPState: c.state, FlagsSeen: ConnVerified | 0x12}
		if err := earlier.Put(k, was); err != nil {
			t.Fatal(err)
		}
		add([2]string{client, "198.51.100.1:8080"}, [2]string{"172.17.0.2:80", client}, c.ctState)
		repin(t, m, earlier)
		m.TakeOverForwarded(t.Context())
		v := flowEntry(t, xdp, k)
		if v == nil || v.LastSeenNs != was.LastSeenNs || v.TCPState != c.want {
			t.Errorf("%s: entry %+v, want state %d last seen at %d", c.what, v, c.want, was.LastSeenNs)
		}
		if got := runTC(t, tc, tcp4("198.51.100.1", "203.0.113.9", 8080, port, 0x18)) == tcOK; got != c.goesOn {
			t.Errorf("%s: the host's data passes: %v", c.what, got)
		}
	}
}

// A packet program that read the table before a refused entry was written can bring the
// connection back afterwards. The takeover looks once more when those programs have ended,
// and leaves a connection that the policy admits by then.
func TestKernelTakeOverKeepsOutWhatComesBack(t *testing.T) {
	xdp, tc := packetPair(t)
	m := flowPolicyManager(t, xdp, tc)
	m.log.SetOutput(io.Discard)
	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
	putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: 1})
	pinEarlierConnections(t, m)
	client := connKey4("203.0.113.9", "198.51.100.1", 40000, 5555)
	answers := reverseKey(client)
	was, path := waitForPackets, ctCountPath
	t.Cleanup(func() { waitForPackets, ctCountPath = was, path })
	ctCountPath = filepath.Join(t.TempDir(), "none")

	for _, allowed := range []bool{false, true} {
		putPacketMap(t, xdp, mapConntrack, client, ConnVal{TCPState: 1, LastSeenNs: monoNow(t), FlagsSeen: ConnVerified | 0x12})
		waits := 0
		waitForPackets = func() error {
			if waits++; waits == 1 {
				if allowed {
					putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: 5555, Proto: protoTCP, Direction: PortDirIngress}, PortPolicyVal{})
				}
				putPacketMap(t, xdp, mapConntrack, client, ConnVal{TCPState: 1, LastSeenNs: monoNow(t), FlagsSeen: ConnReply})
				putPacketMap(t, xdp, mapConntrack, answers, ConnVal{TCPState: 1, LastSeenNs: monoNow(t), FlagsSeen: ConnOutbound})
			}
			return was()
		}
		m.TakeOverForwarded(t.Context())
		v, a := flowEntry(t, xdp, client), flowEntry(t, xdp, answers)
		isOut := v != nil && v.LastSeenNs == neverFresh && v.FlagsSeen&ConnReply == 0 && a == nil
		if isOut == allowed || allowed && a == nil || waits == 0 {
			t.Errorf("admitted by then %v: client %+v, answers %+v after %d waits", allowed, v, a, waits)
		}
	}
}

// While the agent runs, geo allow mode spares the connections that the firewall
// accepted before the mode was set, of the host and of containers. Everything
// else in the policy counts for them too.
func TestKernelTakeOverWhileRunning(t *testing.T) {
	xdp, tc := packetPair(t)
	m := flowPolicyManager(t, xdp, tc)
	m.log.SetOutput(io.Discard)
	wan, add := ctHost(t)
	m.ifIndex = wan
	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1, EnableGeoblock: 1})
	putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: 1})
	putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: 8080, Proto: protoTCP, Direction: PortDirIngress}, PortPolicyVal{})
	putListEntry(t, xdp, false, "203.0.113.66")
	since := monoNow(t)
	putPacketMap(t, xdp, mapGeoConfig, uint32(0), GeoConfig{Mode: geoModeAllowValue, AllowSinceNs: since})
	pinEarlierConnections(t, m)

	conns := []struct {
		what   string
		client string
		port   uint16
		first  uint64
		flags  uint32
		goesOn bool // while the agent runs
	}{
		{"accepted before allow mode", "203.0.113.9:40000", 8080, since - 1, ConnVerified | 0x12, true},
		{"accepted after it", "203.0.113.9:40001", 8080, since + 1, ConnVerified | 0x12, false},
		{"not accepted", "203.0.113.9:40002", 8080, since - 1, 0x12, false},
		{"on a refused port", "203.0.113.9:40003", 5555, since - 1, ConnVerified | 0x12, false},
		{"from a blocked address", "203.0.113.66:40004", 8080, since - 1, ConnVerified | 0x12, false},
	}
	for _, running := range []bool{false, true} {
		for _, forwarded := range []bool{false, true} {
			for _, c := range conns {
				from := netip.MustParseAddrPort(c.client)
				host := "198.51.100.1"
				if forwarded {
					host = "198.51.100.2"
					if !running {
						add([2]string{c.client, fmt.Sprintf("%s:%d", host, c.port)}, [2]string{"172.17.0.2:80", c.client}, 3)
					}
				}
				putPacketMap(t, xdp, mapConntrack, connKey4(from.Addr().String(), host, from.Port(), c.port),
					ConnVal{FirstSeenNs: c.first, LastSeenNs: monoNow(t), Packets: 7, TCPState: 1, FlagsSeen: c.flags})
			}
		}
		m.TakeOverForwarded(t.Context())
		for _, host := range []string{"198.51.100.1", "198.51.100.2"} {
			for _, c := range conns {
				from := netip.MustParseAddrPort(c.client)
				v := flowEntry(t, xdp, connKey4(from.Addr().String(), host, from.Port(), c.port))
				if got := v != nil && v.Packets == 7; got != (running && c.goesOn) {
					t.Errorf("to %s, %s, agent running %v: goes on %v", host, c.what, running, got)
				}
			}
		}
	}
}

// The connections of this host's sockets are read from the files of the kernel,
// an IPv4 connection of a dual-stack socket included.
func TestParseTCPConns(t *testing.T) {
	word := func(s string) string {
		var out string
		for b := net.ParseIP(s).To16(); len(b) > 0; b = b[4:] {
			out += fmt.Sprintf("%08X", binary.NativeEndian.Uint32(b))
		}
		return out
	}
	v4, peer4 := word("198.51.100.1")[24:], word("203.0.113.9")[24:]
	v6, peer6 := word("2001:db8::1"), word("2001:db8::9")
	const rest = " 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0000000000000000 20 4 30 10 -1\n"
	file := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + v4 + ":0016 00000000:0000 0A" + rest +
		"   1: " + v4 + ":9C40 " + peer4 + ":01BB 01" + rest +
		"   2: " + v4 + ":9C41 " + peer4 + ":01BB 06" + rest +
		"   3: " + v4 + ":9C42 " + peer4 + ":01BB 08" + rest +
		"   4: " + word("198.51.100.1") + ":9C43 " + word("203.0.113.9") + ":01BB 01" + rest +
		"   5: " + v6 + ":9C44 " + peer6 + ":01BB 04" + rest +
		"   6: " + v4 + ":9C45 " + peer4[:6] + ":01BB 01" + rest +
		"   7: " + v4 + ":9C46 " + peer4 + " 01" + rest
	want := []ConnKey{
		connKey4("198.51.100.1", "203.0.113.9", 40000, 443), connKey4("198.51.100.1", "203.0.113.9", 40002, 443),
		connKey4("198.51.100.1", "203.0.113.9", 40003, 443), connKey4("2001:db8::1", "2001:db8::9", 40004, 443),
	}
	var got []ConnKey
	if err := parseTCPConns(strings.NewReader(file), func(k ConnKey) { got = append(got, k) }); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("connections %+v (%v), want %+v", got, err, want)
	}
}

// What the firewall recorded about a connection of the host holds after a start:
// one that the host opened meets the egress policy, one that it accepted goes on.
func TestKernelStartKeepsWhoOpened(t *testing.T) {
	path := ctCountPath
	t.Cleanup(func() { ctCountPath = path })
	ctCountPath = filepath.Join(t.TempDir(), "none")
	for _, fam := range adoptFamilies {
		for _, opened := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, opened by the host %v", fam.name, opened), func(t *testing.T) {
				lc := establishedLoopback(t, fam.network)
				xdp, tc := packetPair(t)
				m := flowPolicyManager(t, xdp, tc)
				var logs strings.Builder
				m.log.SetOutput(&logs)
				out := connKey4(lc.host, lc.host, lc.srvPort, lc.cliPort)
				record, v := reverseKey(out), ConnVal{TCPState: 1, FlagsSeen: ConnVerified | 0x12}
				denied := uint32(tcOK)
				if opened {
					record, v, denied = out, ConnVal{TCPState: 1, FlagsSeen: ConnOutbound | 0x12}, tcShot
				}
				if err := pinEarlierConnections(t, m).Put(record, v); err != nil {
					t.Fatal(err)
				}
				putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
				pkt := fam.pkt(lc.host, lc.host, lc.srvPort, lc.cliPort, 0x18)
				egress := func(deny, want uint32) {
					t.Helper()
					putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultEgress: deny})
					m.TakeOverForwarded(t.Context())
					if got := runTC(t, tc, pkt); got != want {
						t.Fatalf("egress deny %d: verdict %d, want %d", deny, got, want)
					}
				}
				if got := runTC(t, tc, pkt); got != tcOK { // before the policy
					t.Fatalf("verdict %d without a policy", got)
				}
				egress(1, denied)
				if v := flowEntry(t, xdp, out); opened != (v != nil && v.LastSeenNs == neverFresh) {
					t.Errorf("entry of the refused connection: %+v", v)
				}
				if v := flowEntry(t, xdp, reverseKey(out)); opened != (v == nil) {
					t.Errorf("entry of an accepted connection: %+v", v)
				}
				egress(0, tcOK)
				egress(0, tcOK)
				if v := flowEntry(t, xdp, out); opened != (v != nil && v.Packets == 2) {
					t.Errorf("entry of the connection in use: %+v", v)
				}
				egress(1, denied) // the agent goes on with its own table
				if logs.Len() != 0 {
					t.Errorf("log: %q", logs.String())
				}
			})
		}
	}
}

// pinEarlierConnections gives m a directory with the table of an earlier agent,
// which it returns.
func pinEarlierConnections(t *testing.T, m *Manager) *cebpf.Map {
	t.Helper()
	m.cfg.PinPath = fmt.Sprintf("/sys/fs/bpf/wafio-test-%d-%s", unix.Getpid(), strings.ReplaceAll(t.Name(), "/", "-"))
	if err := os.Mkdir(m.cfg.PinPath, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(m.cfg.PinPath) })
	return pinMap(t, m, uint32(binary.Size(ConnKey{})), uint32(binary.Size(ConnVal{})))
}

// repin puts c where m looks for the connections of an earlier agent.
func repin(t *testing.T, m *Manager, c *cebpf.Map) {
	t.Helper()
	_ = c.Unpin()
	_ = os.Remove(m.pinnedConnections())
	if err := c.Pin(m.pinnedConnections()); err != nil {
		t.Fatal(err)
	}
}

// pinMap puts a new map where m looks for the connections of an earlier agent.
func pinMap(t *testing.T, m *Manager, key, value uint32) *cebpf.Map {
	t.Helper()
	c, err := cebpf.NewMap(&cebpf.MapSpec{Type: cebpf.LRUHash, KeySize: key, ValueSize: value, MaxEntries: 65536})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	repin(t, m, c)
	return c
}

// Only a table that the agent itself left counts as the earlier connections. Any
// other is reported, and the next start has one again.
func TestKernelEarlierConnections(t *testing.T) {
	xdp, tc := packetPair(t)
	m := flowPolicyManager(t, xdp, tc)
	var logs strings.Builder
	m.log.SetOutput(&logs)
	good := func() { pinMap(t, m, uint32(binary.Size(ConnKey{})), uint32(binary.Size(ConnVal{}))) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pinEarlierConnections(t, m)
	path := m.pinnedConnections()
	for _, tc := range []struct {
		name   string
		plant  func()
		reason string // empty: usable
		heals  bool   // by the start that finds it
	}{
		{"left by an agent", good, "", true},
		{"none", func() { must(os.Remove(path)) }, "", true},
		{"other user", func() { good(); must(os.Chown(path, 65534, 65534)) }, "not private to the agent", true},
		{"writable by others", func() { good(); must(os.Chmod(path, 0o666)) }, "not private to the agent", true},
		{"link", func() { must(os.Rename(path, path+"2")); must(os.Symlink(path+"2", path)) }, "not private to the agent", true},
		{"other values", func() { pinMap(t, m, uint32(binary.Size(ConnKey{})), 8) }, "holds other entries", true},
		{"other keys", func() { pinMap(t, m, 4, uint32(binary.Size(ConnVal{}))) }, "holds other entries", true},
		{"directory of another user", func() { good(); must(os.Chown(m.cfg.PinPath, 65534, 65534)) }, "not private to the agent", false},
	} {
		tc.plant()
		logs.Reset()
		m.TakeOverForwarded(t.Context())
		if got := logs.String(); tc.reason == "" && got != "" || !strings.Contains(got, tc.reason) {
			t.Errorf("%s: %q", tc.name, got)
		}
		earlier, err := m.earlierConnections()
		if tc.heals != (err == nil && earlier != nil) {
			t.Errorf("%s: for the next start %v (%v)", tc.name, earlier, err)
		}
		_ = earlier.Close()
	}
}

// A policy pushed while the copy runs decides about the rest of the table.
func TestKernelTakeOverFollowsPush(t *testing.T) {
	xdp, tc := packetPair(t)
	m := flowPolicyManager(t, xdp, tc)
	var logs strings.Builder
	m.log.SetOutput(&logs)
	wan, add := ctHost(t)
	m.ifIndex = wan
	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
	putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultEgress: 1})
	earlier := pinEarlierConnections(t, m)
	const all = 5000
	for i := range all {
		client := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 40000).String()
		add([2]string{client, "198.51.100.1:8080"}, [2]string{"172.17.0.2:80", client}, 3)
		from := netip.MustParseAddrPort(client)
		if err := earlier.Put(connKey4(from.Addr().String(), "198.51.100.1", from.Port(), 8080), ConnVal{TCPState: 1, FlagsSeen: ConnVerified}); err != nil {
			t.Fatal(err)
		}
	}

	conns := xdp.Maps[mapConntrack]
	before := make(chan int, 1)
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		defer close(before)
		var k ConnKey
		for conns.NextKey(nil, &k) != nil {
			if ctx.Err() != nil {
				return
			}
		}
		defer LockFirewallWrites()()
		deny := PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: 1}
		if err := xdp.Maps[mapPortPolicyConfig].Put(uint32(0), deny); err != nil {
			t.Error(err)
		}
		n, v := 0, ConnVal{}
		for iter := conns.Iterate(); iter.Next(&k, &v); {
			n++
		}
		before <- n
	}()
	m.TakeOverForwarded(t.Context())
	cancel()
	n := <-before
	if want := fmt.Sprintf("took over %d forwarded connections", n); n == all || !strings.Contains(logs.String(), want) ||
		!strings.Contains(logs.String(), fmt.Sprintf("%d refused", all-n)) {
		t.Errorf("%d of %d connections had an entry at the push: %q", n, all, logs.String())
	}
}

// withoutNetAdmin runs f on this thread without CAP_NET_ADMIN.
func withoutNetAdmin(t *testing.T, f func()) {
	t.Helper()
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&hdr, &caps[0]); err != nil {
		t.Fatal(err)
	}
	all := caps[0].Effective
	caps[0].Effective &^= 1 << unix.CAP_NET_ADMIN
	if err := unix.Capset(&hdr, &caps[0]); err != nil {
		t.Fatal(err)
	}
	f()
	caps[0].Effective = all
	if err := unix.Capset(&hdr, &caps[0]); err != nil {
		t.Fatal(err)
	}
}
