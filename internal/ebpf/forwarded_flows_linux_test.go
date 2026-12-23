//go:build linux

package ebpf

import (
	"encoding/binary"
	"net"
	"net/netip"
	"reflect"
	"testing"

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
		if got := f.entries(wan, route); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: entries %+v, want %+v", tc.name, got, tc.want)
		}
	}
}
