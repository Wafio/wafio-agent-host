//go:build linux

package ebpf

import (
	"encoding/binary"
	"errors"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// A connection this host forwards has no socket here that proves it to the
// programs, but netfilter's connection table outlives the agent and knows it.

const (
	ctStatusAssured = 1 << 2 // IPS_ASSURED: both sides sent, the handshake is over
	// TCP states of the table (enum tcp_conntrack) in which data can still come.
	ctTCPEstablished = 3
	ctTCPCloseWait   = 5
	// takeoverLimit bounds the start on a host with a very large table: the host
	// has no policy until it ends.
	takeoverLimit = time.Second
)

// ctFlow is a TCP connection of the kernel's table: the addresses and ports of
// the opener's packets and of the answers, each as it comes in to this host.
type ctFlow struct {
	orig, reply ConnKey
	closing     bool // one side has sent its FIN
}

// ctAttr returns the value at a path of nested attributes, nil when absent.
func ctAttr(b []byte, path ...uint16) []byte {
	for _, typ := range path {
		attrs, err := nl.ParseRouteAttr(b)
		if err != nil {
			return nil
		}
		b = nil
		for _, a := range attrs {
			if a.Attr.Type&nl.NLA_TYPE_MASK == typ {
				b = a.Value
			}
		}
	}
	return b
}

// ctTuple decodes one direction of a TCP connection.
func ctTuple(b []byte) (k ConnKey, ok bool) {
	ip, proto := ctAttr(b, nl.CTA_TUPLE_IP), ctAttr(b, nl.CTA_TUPLE_PROTO)
	src, dst := ctAttr(ip, nl.CTA_IP_V4_SRC), ctAttr(ip, nl.CTA_IP_V4_DST)
	if src == nil {
		src, dst = ctAttr(ip, nl.CTA_IP_V6_SRC), ctAttr(ip, nl.CTA_IP_V6_DST)
	}
	num, sport, dport := ctAttr(proto, nl.CTA_PROTO_NUM), ctAttr(proto, nl.CTA_PROTO_SRC_PORT), ctAttr(proto, nl.CTA_PROTO_DST_PORT)
	if len(num) != 1 || num[0] != unix.IPPROTO_TCP || len(sport) != 2 || len(dport) != 2 {
		return k, false
	}
	k = ConnKey{Src: IPKeyFromIP(src), Dst: IPKeyFromIP(dst), Proto: unix.IPPROTO_TCP,
		Sport: binary.NativeEndian.Uint16(sport), Dport: binary.NativeEndian.Uint16(dport)}
	return k, k.Src.Family != 0 && k.Src.Family == k.Dst.Family
}

// parseCTFlow decodes a message of the table's dump. ok is false for anything
// but a TCP connection that both sides use.
func parseCTFlow(msg []byte) (f ctFlow, ok bool) {
	if len(msg) < nl.SizeofNfgenmsg {
		return f, false
	}
	b := msg[nl.SizeofNfgenmsg:]
	status := ctAttr(b, nl.CTA_STATUS)
	state := ctAttr(b, nl.CTA_PROTOINFO, nl.CTA_PROTOINFO_TCP, nl.CTA_PROTOINFO_TCP_STATE)
	if len(status) != 4 || binary.BigEndian.Uint32(status)&ctStatusAssured == 0 ||
		len(state) != 1 || state[0] < ctTCPEstablished || state[0] > ctTCPCloseWait {
		return f, false
	}
	orig, ok1 := ctTuple(ctAttr(b, nl.CTA_TUPLE_ORIG))
	reply, ok2 := ctTuple(ctAttr(b, nl.CTA_TUPLE_REPLY))
	return ctFlow{orig, reply, state[0] != ctTCPEstablished}, ok1 && ok2
}

// ctRoute is where the route to an address leads.
type ctRoute struct {
	link  int
	local bool // an address of this host
}

// ctEntry is a key and the marks of its value in wafio_conntrack.
type ctEntry struct {
	key  ConnKey
	mark uint32
}

func reverseKey(k ConnKey) ConnKey {
	k.Src, k.Dst, k.Sport, k.Dport = k.Dst, k.Src, k.Dport, k.Sport
	return k
}

// entries returns what the programs on interface link would hold for f: an
// outbound entry when the answers come in there, an inbound one when the
// opener's packets do. A socket on this host needs none: the programs prove it.
func (f ctFlow) entries(link int, route func(IPKey) ctRoute) []ctEntry {
	opener, server := route(f.orig.Src), route(f.reply.Src)
	out := reverseKey(f.reply)
	if out == f.orig && (opener.local || server.local) {
		return nil
	}
	var es []ctEntry
	if server.link == link {
		es = append(es, ctEntry{out, ConnOutbound})
	}
	if opener.link == link && (out != f.orig || es == nil) {
		es = append(es, ctEntry{f.orig, ConnVerified | ConnHostAcked})
	}
	return es
}

// takeOverForwarded writes the TCP connections this host forwards through the
// interface into the empty table; a UDP flow recovers with its next packet.
// shortcut: no route names a member of a bond or bridge, so nothing is taken
// over on one; follow the master when an agent has to run there.
func (m *Manager) takeOverForwarded() {
	// Asking a kernel without the table would load it.
	if _, err := os.Stat("/proc/sys/net/netfilter/nf_conntrack_count"); err != nil || m.conntrackMap == nil {
		return
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		m.log.Printf("WARN: take over forwarded connections: %v", err)
		return
	}
	defer h.Close()
	routes := map[IPKey]ctRoute{}
	route := func(ip IPKey) ctRoute {
		r, ok := routes[ip]
		if !ok {
			if found, err := h.RouteGet(ip.ToIP()); err == nil && len(found) > 0 {
				r = ctRoute{found[0].LinkIndex, found[0].Type == unix.RTN_LOCAL}
			}
			routes[ip] = r
		}
		return r
	}
	start, taken, cut := time.Now(), 0, false
	now := m.ktimeNow()
	req := nl.NewNetlinkRequest(int(netlink.ConntrackTable)<<8|nl.IPCTNL_MSG_CT_GET, unix.NLM_F_DUMP)
	req.AddData(&nl.Nfgenmsg{NfgenFamily: unix.AF_UNSPEC, Version: nl.NFNETLINK_V0})
	err = req.ExecuteIter(unix.NETLINK_NETFILTER, 0, func(msg []byte) bool {
		if cut = time.Since(start) > takeoverLimit; cut {
			return false
		}
		f, ok := parseCTFlow(msg)
		if !ok {
			return true
		}
		for _, e := range f.entries(m.ifIndex, route) {
			v := ConnVal{FirstSeenNs: now, LastSeenNs: now, TCPState: 1, FlagsSeen: e.mark}
			if f.closing {
				v.TCPState = 2
			}
			if m.conntrackMap.Update(e.key, v, ebpf.UpdateNoExist) == nil {
				taken++
			}
		}
		return true
	})
	if err != nil && !errors.Is(err, nl.ErrDumpInterrupted) {
		m.log.Printf("WARN: read the kernel's connection table: %v; forwarded connections may have to reconnect", err)
	}
	if cut {
		m.log.Printf("WARN: the kernel's connection table took longer than %v; some forwarded connections may have to reconnect", takeoverLimit)
	}
	if taken > 0 {
		m.log.Printf("took over %d forwarded connections in %v", taken, time.Since(start).Round(time.Millisecond))
	}
}
