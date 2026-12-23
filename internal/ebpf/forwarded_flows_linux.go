//go:build linux

package ebpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
)

// placeTries bounds placeInbound. With a stream at full speed one try in twenty
// meets a packet that undoes it.
const placeTries = 20

var (
	// takeoverLimit bounds how long a very large table keeps the agent from its
	// control plane. The policy is in force meanwhile. A full table of the default
	// size (262144) takes about 15 s with half a CPU.
	takeoverLimit = 30 * time.Second
	// ctCountPath exists while the kernel keeps the table.
	ctCountPath = "/proc/sys/net/netfilter/nf_conntrack_count"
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

// entries returns what the programs on an interface would hold for f, with over
// the links whose packets pass it: an outbound entry when the answers come in
// there, an inbound one when the opener's packets do. A socket on this host needs
// none: the programs prove it.
func (f ctFlow) entries(over map[int]bool, route func(IPKey) ctRoute) []ctEntry {
	opener, server := route(f.orig.Src), route(f.reply.Src)
	out := reverseKey(f.reply)
	if out == f.orig && (opener.local || server.local) {
		return nil
	}
	var es []ctEntry
	if over[server.link] {
		es = append(es, ctEntry{out, ConnOutbound})
	}
	if over[opener.link] && (out != f.orig || es == nil) {
		es = append(es, ctEntry{f.orig, ConnVerified | ConnHostAcked})
	}
	return es
}

// TakeOverForwarded lets the TCP connections this host already forwards through
// the interface go on; a UDP flow recovers with its next packet. Call it once,
// with the saved policy in the maps and before the control plane connects: a
// connection that the policy in force would not let open ends, also one opened
// between the attach and the policy. A push may land meanwhile.
func (m *Manager) TakeOverForwarded(ctx context.Context) {
	err := errors.Join(m.dropRefused(), m.copyForwarded(ctx))
	if err != nil && !errors.Is(err, ErrNotRunning) {
		m.log.Printf("WARN: take over forwarded connections: %v; some may have to reconnect", err)
	}
}

// ErrNotRunning: the firewall did not start or has stopped.
var ErrNotRunning = errors.New("the firewall is not running")

// lockPolicy keeps the policy as it is until the returned function runs.
func (m *Manager) lockPolicy() (*flowPolicy, func(), error) {
	unlock := LockFirewallWrites() // before m.mu, as every writer takes them
	m.mu.RLock()
	release := func() { m.mu.RUnlock(); unlock() }
	err := ErrNotRunning
	if m.conntrackMap != nil {
		var policy *flowPolicy
		if policy, err = m.newFlowPolicy(); err == nil {
			return policy, release, nil
		}
	}
	release()
	return nil, nil, err
}

// dropRefused ends what the policy would not have let the programs track. An
// inbound entry without a SYN was open before and has a socket here; an outbound
// one comes back when it has.
func (m *Manager) dropRefused() error {
	policy, release, err := m.lockPolicy()
	if err != nil {
		return err
	}
	defer release()
	var refused []ctEntry
	var k ConnKey
	var v ConnVal
	iter := m.conntrackMap.Iterate()
	for iter.Next(&k, &v) {
		opened := k.Proto == unix.IPPROTO_UDP || k.Proto == unix.IPPROTO_TCP && v.FlagsSeen&(0x02|ConnOutbound) != 0
		if opened && v.FlagsSeen&ConnReply == 0 && !policy.admits(k, v.FlagsSeen&ConnOutbound != 0) {
			refused = append(refused, ctEntry{k, v.FlagsSeen})
		}
	}
	err = iter.Err()
	for _, r := range refused {
		// Only this mark says that a client opened it. An entry kept for a UDP flow
		// of the host would make its next packet an answer.
		if r.mark&ConnVerified != 0 {
			m.placeInbound(policy, r.key, 1)
		} else if e := m.conntrackMap.Delete(r.key); e != nil && !errors.Is(e, ebpf.ErrKeyNotExist) {
			err = errors.Join(err, e)
		}
	}
	return err
}

// placeInbound gives the connection k of a client an entry in the TCP state if the
// policy admits it, and removes the outbound entry that TC makes of answers it sees
// first. A refused connection gets one too when its answers may leave: it marks them
// as answers and lets nothing in, and without it TC would make that entry again.
//
// The programs run meanwhile. While the outbound entry exists, XDP lets the client
// in and marks the other as an entry of replies, and then TC makes the outbound one
// again. So only a look that finds both as they should be ends this. A try ends with
// the client out, the last one too.
func (m *Manager) placeInbound(policy *flowPolicy, k ConnKey, state uint32) (admitted, written bool) {
	v := ConnVal{FirstSeenNs: policy.now, LastSeenNs: policy.now, TCPState: state, FlagsSeen: ConnVerified | ConnHostAcked}
	answers := reverseKey(k)
	admitted = policy.admits(k, false)
	none := !admitted && !policy.admits(answers, true)
	for range placeTries {
		var present ConnVal
		exists := m.conntrackMap.Lookup(k, &present) == nil
		// Geo allow mode spares a connection older than itself.
		right := exists && present.FlagsSeen&(ConnVerified|ConnReply) == ConnVerified &&
			(admitted || present.FirstSeenNs >= v.FirstSeenNs)
		switch {
		case none:
			right = !exists
			_ = m.conntrackMap.Delete(k)
		case !right && m.conntrackMap.Update(k, v, ebpf.UpdateAny) == nil:
			written = true
		}
		if errors.Is(m.conntrackMap.Delete(answers), ebpf.ErrKeyNotExist) && right {
			break
		}
	}
	return admitted, written
}

// takeOver writes e if the policy in force admits it. taken is false when the
// programs already had such an entry.
func (m *Manager) takeOver(e ctEntry, closing bool) (admitted, taken bool, err error) {
	policy, release, err := m.lockPolicy()
	if err != nil {
		return false, false, err
	}
	defer release()
	state := uint32(1)
	if closing {
		state = 2
	}
	if e.mark&ConnOutbound == 0 {
		admitted, taken = m.placeInbound(policy, e.key, state)
		return admitted, taken, nil
	}
	if !policy.admits(e.key, true) {
		return false, false, nil
	}
	v := ConnVal{FirstSeenNs: policy.now, LastSeenNs: policy.now, TCPState: state, FlagsSeen: e.mark}
	return true, m.conntrackMap.Update(e.key, v, ebpf.UpdateNoExist) == nil, nil
}

// copyForwarded writes the connections of the kernel's table that the policy admits.
func (m *Manager) copyForwarded(ctx context.Context) error {
	// Asking a kernel without the table would load it.
	if _, err := os.Stat(ctCountPath); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, takeoverLimit)
	defer cancel()
	m.mu.RLock()
	index := m.ifIndex
	m.mu.RUnlock()
	over, err := linksOver(index)
	if err != nil {
		return err
	}
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return err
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
	// A socket of its own: closing it ends the dump, which would run to its end.
	s, err := nl.Subscribe(unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer s.Close()
	wait := unix.NsecToTimeval(takeoverLimit.Nanoseconds())
	if err := s.SetReceiveTimeout(&wait); err != nil {
		return err
	}
	start, taken, refused := time.Now(), 0, 0
	var failed error
	req := nl.NewNetlinkRequest(int(netlink.ConntrackTable)<<8|nl.IPCTNL_MSG_CT_GET, unix.NLM_F_DUMP)
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_NETFILTER: {Socket: s}}
	req.AddData(&nl.Nfgenmsg{NfgenFamily: unix.AF_UNSPEC, Version: nl.NFNETLINK_V0})
	err = req.ExecuteIter(unix.NETLINK_NETFILTER, 0, func(msg []byte) bool {
		if ctx.Err() != nil {
			s.Close()
			return false
		}
		f, ok := parseCTFlow(msg)
		if !ok {
			return true
		}
		for _, e := range f.entries(over, route) {
			admitted, written, err := m.takeOver(e, f.closing)
			if err != nil {
				failed = err
				s.Close()
				return false
			}
			if !admitted {
				refused++
			} else if written {
				taken++
			}
		}
		return true
	})
	if taken+refused > 0 {
		m.log.Printf("took over %d forwarded connections in %v, %d refused by the policy", taken, time.Since(start).Round(time.Millisecond), refused)
	}
	switch {
	case failed != nil:
		return failed
	case err == nil || errors.Is(err, nl.ErrDumpInterrupted): // read to the end
		return nil
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("the kernel's connection table took longer than %v", takeoverLimit)
	case ctx.Err() != nil:
		return nil
	}
	return fmt.Errorf("read the kernel's connection table: %w", err)
}
