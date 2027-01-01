//go:build linux

package ebpf

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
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

// holdTries bounds holdInbound. With a stream at full speed one try in twenty
// meets a packet that undoes it.
const holdTries = 20

var (
	// takeoverLimit bounds how long a very large table keeps the agent from its
	// control plane. The policy is in force meanwhile. A full table of the default
	// size (262144) takes about 15 s with half a CPU.
	takeoverLimit = 30 * time.Second
	// ctCountPath exists while the kernel keeps the table.
	ctCountPath = "/proc/sys/net/netfilter/nf_conntrack_count"
	// waitForPackets returns once the packet programs that ran at the call have ended.
	waitForPackets = waitForHooks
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
// the interface go on; a UDP flow recovers with its next packet. Call it after a
// start, with the saved policy in the maps and before the control plane connects,
// and when XDP is back under a running agent. A connection that the policy in
// force would not let open ends, also one opened between the attach and the
// policy; what geo allow mode spares goes on. A push may land meanwhile.
func (m *Manager) TakeOverForwarded(ctx context.Context) {
	earlier, err := m.earlierConnections()
	defer func() { _ = earlier.Close() }() // may be nil
	var out refusedClients
	err = errors.Join(err, m.dropRefused(earlier, &out), m.keepHostOpened(earlier), m.copyForwarded(ctx, earlier, &out))
	err = errors.Join(err, m.keepOut(out), m.pinConnections()) // out is full by now
	if err != nil && !errors.Is(err, errNotRunning) {
		m.log.Printf("WARN: take over forwarded connections: %v; some may have to reconnect", err)
	}
}

// pinnedConnections is where the connection table outlives the agent, so that
// the next start knows which connections the firewall saw open, also after a
// crash. A version that changes the entries or their marks needs another name.
func (m *Manager) pinnedConnections() string { return filepath.Join(m.cfg.PinPath, mapConntrack) }

// earlierConnections opens the table of the agent that ran before, nil when
// there is none.
func (m *Manager) earlierConnections() (*ebpf.Map, error) {
	path := m.pinnedConnections()
	for _, p := range []string{m.cfg.PinPath, path} {
		var st unix.Stat_t
		switch err := unix.Lstat(p, &st); {
		case errors.Is(err, unix.ENOENT):
			return nil, nil
		case err != nil:
			return nil, fmt.Errorf("%s: %w", p, err)
		case int(st.Uid) != os.Geteuid() || st.Mode&0o022 != 0: // a link has mode 0777
			return nil, fmt.Errorf("%s is not private to the agent", p)
		}
	}
	earlier, err := ebpf.LoadPinnedMap(path, &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("open the earlier connections: %w", err)
	}
	if earlier.KeySize() != uint32(binary.Size(ConnKey{})) || earlier.ValueSize() != uint32(binary.Size(ConnVal{})) {
		_ = earlier.Close()
		return nil, fmt.Errorf("%s holds other entries", path)
	}
	return earlier, nil
}

// pinConnections leaves the table of this agent for the next start.
func (m *Manager) pinConnections() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conntrackMap == nil {
		return errNotRunning
	}
	m.takenOver = m.conntrackMap
	path := m.pinnedConnections()
	_ = m.conntrackMap.Unpin() // else Pin takes a path it knows for done
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("replace the earlier connections: %w", err)
	}
	if err := m.conntrackMap.Pin(path); err != nil {
		return fmt.Errorf("keep the connections for the next start: %w", err)
	}
	return nil
}

var errNotRunning = errors.New("the firewall is not running")

// lockPolicy keeps the policy as it is until the returned function runs.
func (m *Manager) lockPolicy() (*flowPolicy, func(), error) {
	unlock := LockFirewallWrites() // before m.mu, as every writer takes them
	m.mu.RLock()
	release := func() { m.mu.RUnlock(); unlock() }
	err := errNotRunning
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
// one comes back when it has. Only a connection that the earlier table does not
// know is forgotten: who opened the others stays known.
func (m *Manager) dropRefused(earlier *ebpf.Map, out *refusedClients) error {
	policy, release, err := m.lockPolicy()
	if err != nil {
		return err
	}
	defer release()
	for _, table := range m.flowTables() {
		err = errors.Join(err, m.dropRefusedIn(table, policy, earlier, out))
	}
	return err
}

func (m *Manager) dropRefusedIn(table *ebpf.Map, policy *flowPolicy, earlier *ebpf.Map, out *refusedClients) error {
	var refused []ctEntry
	var k ConnKey
	var v ConnVal
	iter := table.Iterate()
	for iter.Next(&k, &v) {
		out := v.FlagsSeen&ConnOutbound != 0
		opened := k.Proto == unix.IPPROTO_UDP || k.Proto == unix.IPPROTO_TCP && v.FlagsSeen&(0x02|ConnOutbound) != 0
		if opened && v.FlagsSeen&ConnReply == 0 && !policy.admits(k, out) && !policy.spares(k, v) {
			refused = append(refused, ctEntry{k, v.FlagsSeen})
		}
	}
	err := iter.Err()
	for _, r := range refused {
		// Only this mark says that a client opened it. An entry kept for a UDP flow
		// of the host would make its next packet an answer.
		var e error
		switch {
		case r.mark&ConnVerified != 0:
			m.holdInbound(r.key, policy.refusedVal())
			*out = append(*out, r.key)
		case r.key.Proto == unix.IPPROTO_TCP && hasOpened(earlier, r.key):
			e = table.Update(r.key, openedVal(policy.now), ebpf.UpdateExist)
		default:
			e = table.Delete(r.key)
		}
		if e != nil && !errors.Is(e, ebpf.ErrKeyNotExist) {
			err = errors.Join(err, e)
		}
	}
	return err
}

// keepHostOpened marks the connections of this host's sockets that the host
// opened itself, as the earlier table has them. TC lets the next packet of one
// through if the egress policy does, and only that makes the entry fresh.
func (m *Manager) keepHostOpened(earlier *ebpf.Map) error {
	if earlier == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.conntrackMap == nil {
		return errNotRunning
	}
	now, err := monotonicNow()
	if err != nil {
		return fmt.Errorf("read the clock: %w", err)
	}
	for _, table := range []string{"tcp", "tcp6"} {
		f, e := os.Open("/proc/thread-self/net/" + table)
		if errors.Is(e, os.ErrNotExist) {
			continue // no IPv6
		}
		if e == nil {
			e = parseTCPConns(f, func(k ConnKey) {
				if hasOpened(earlier, k) && m.conntrackMap.Update(k, openedVal(now), ebpf.UpdateNoExist) == nil {
					// TC may have seen a packet before this entry.
					_ = m.conntrackMap.Delete(reverseKey(k))
				}
			})
			_ = f.Close()
		}
		if e != nil {
			err = errors.Join(err, fmt.Errorf("read the connections of this host: %w", e))
		}
	}
	return err
}

// parseTCPConns calls visit with every connection of /proc/net/tcp or tcp6
// content, keyed as the host sends it.
func parseTCPConns(r io.Reader, visit func(ConnKey)) error {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())                  // sl local remote state ...
		if len(f) < 4 || f[3] == "0A" || f[3] == "06" { // TCP_LISTEN, TCP_TIME_WAIT
			continue
		}
		src, sport, ok1 := procTCPEnd(f[1])
		dst, dport, ok2 := procTCPEnd(f[2])
		if ok1 && ok2 {
			visit(ConnKey{Src: src, Dst: dst, Sport: sport, Dport: dport, Proto: unix.IPPROTO_TCP})
		}
	}
	return sc.Err()
}

// procTCPEnd decodes an address of those files: words in the byte order of the
// host, a colon and the port.
func procTCPEnd(s string) (ip IPKey, port uint16, ok bool) {
	addr, portHex, _ := strings.Cut(s, ":")
	raw, err1 := hex.DecodeString(addr)
	p, err2 := hex.DecodeString(portHex)
	if err1 != nil || err2 != nil || len(p) != 2 || len(raw) != net.IPv4len && len(raw) != net.IPv6len {
		return ip, 0, false
	}
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	return IPKeyFromIP(raw), binary.NativeEndian.Uint16(p), true
}

// neverFresh is a time of last use that no uptime makes recent.
const neverFresh = math.MaxUint64

// refusedVal is the entry of a connection that the policy refuses: the client
// stays out, and the answers meet the egress policy without TC taking them for a
// connection of the host. Geo allow mode does not spare one that starts now.
func (p *flowPolicy) refusedVal() ConnVal {
	return ConnVal{FirstSeenNs: p.now, LastSeenNs: neverFresh, TCPState: 1}
}

// openedVal is the entry of a connection that the host opened, before its next
// packet.
func openedVal(now uint64) ConnVal {
	return ConnVal{FirstSeenNs: now, LastSeenNs: neverFresh, TCPState: 1, FlagsSeen: ConnOutbound}
}

func hasOpened(conns *ebpf.Map, k ConnKey) bool {
	var v ConnVal
	return found(conns, k, &v) && v.FlagsSeen&ConnOutbound != 0
}

// accepted reports whether the programs saw a client open the connection and the
// host accept it.
func (v ConnVal) accepted() bool {
	return v.FlagsSeen&(ConnVerified|ConnReply|ConnOutbound) == ConnVerified && v.LastSeenNs != neverFresh
}

func acceptedEntry(conns *ebpf.Map, k ConnKey) (v ConnVal, ok bool) {
	ok = found(conns, k, &v) && v.accepted()
	return v, ok
}

// holdInbound gives the connection k of a client the entry v, unless the one of
// the programs says as much, and removes the outbound entry that TC makes of
// answers it sees first.
//
// The programs run meanwhile. While the outbound entry exists, XDP lets the client
// in and marks the other as an entry of replies, and then TC makes the outbound one
// again. So only a look that finds both as they should be ends this. A try ends with
// the client out, the last one too.
func (m *Manager) holdInbound(k ConnKey, v ConnVal) (written bool) {
	answers := reverseKey(k)
	for range holdTries {
		var present ConnVal
		right := found(m.conntrackMap, k, &present)
		if v.LastSeenNs == neverFresh {
			// XDP changes both with every packet it lets in.
			right = right && present.LastSeenNs == neverFresh && present.FlagsSeen&ConnReply == 0
		} else {
			right = right && present.accepted()
		}
		if !right && m.conntrackMap.Update(k, v, ebpf.UpdateAny) == nil {
			written = true
		}
		if errors.Is(m.conntrackMap.Delete(answers), ebpf.ErrKeyNotExist) && right {
			break
		}
	}
	return written
}

// takeOver writes e if the policy in force admits it and counts the result. The
// entry of a client's connection lets the answers past the egress policy, and the
// kernel's table does not tell where the client's packets came in. So only a
// connection that the programs accepted gets one, before the restart or since, with
// its age and state; the packets of any other meet the policy in both directions.
func (m *Manager) takeOver(e ctEntry, closing bool, earlier *ebpf.Map, n *takeOverCount, out *refusedClients) error {
	policy, release, err := m.lockPolicy()
	if err != nil {
		return err
	}
	defer release()
	outbound := e.mark&ConnOutbound != 0
	v := ConnVal{FirstSeenNs: policy.now, LastSeenNs: policy.now, TCPState: 1, FlagsSeen: e.mark}
	seen := outbound
	if !outbound {
		var accepted ConnVal
		if accepted, seen = acceptedEntry(m.conntrackMap, e.key); !seen {
			accepted, seen = acceptedEntry(earlier, e.key)
		}
		v.LastSeenNs, v.TCPState = accepted.LastSeenNs, accepted.TCPState
	}
	if closing {
		v.TCPState = max(v.TCPState, 2) // a reset one stays so
	}
	var present ConnVal
	switch admitted := policy.admits(e.key, outbound); {
	case !admitted && found(m.conntrackMap, e.key, &present) && policy.spares(e.key, present):
		m.holdInbound(e.key, present)
	case !admitted:
		n.refused++
		if !outbound {
			m.holdInbound(e.key, policy.refusedVal())
			*out = append(*out, e.key)
		}
	case outbound:
		if m.conntrackMap.Update(e.key, v, ebpf.UpdateNoExist) == nil {
			n.taken++
		}
	case !seen:
		n.unseen++
	case m.holdInbound(e.key, v):
		n.taken++
	}
	return nil
}

// refusedClients are the connections that holdInbound keeps out.
type refusedClients []ConnKey

// keepOut looks at them again once the packet programs have ended that ran while their
// entries were written: one that read the table before can bring a connection back after
// holdInbound last looked. A connection that the policy in force admits is left alone.
func (m *Manager) keepOut(out refusedClients) error {
	for range holdTries {
		if len(out) == 0 {
			return nil
		}
		if err := waitForPackets(); err != nil {
			return fmt.Errorf("look at the refused connections again: %w", err)
		}
		policy, release, err := m.lockPolicy()
		if err != nil {
			return err
		}
		var back refusedClients
		for _, k := range out {
			var client, answers ConnVal
			isOut := found(m.conntrackMap, k, &client) && client.LastSeenNs == neverFresh && client.FlagsSeen&ConnReply == 0 &&
				!found(m.conntrackMap, reverseKey(k), &answers)
			if !isOut && !policy.admits(k, false) {
				m.holdInbound(k, policy.refusedVal())
				back = append(back, k)
			}
		}
		release()
		out = back
	}
	if len(out) > 0 {
		return fmt.Errorf("%d refused connections kept coming back", len(out))
	}
	return nil
}

type takeOverCount struct{ taken, refused, unseen int }

// copyForwarded takes over the connections of the kernel's table.
func (m *Manager) copyForwarded(ctx context.Context, earlier *ebpf.Map, out *refusedClients) error {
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
	start := time.Now()
	var n takeOverCount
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
			if err := m.takeOver(e, f.closing, earlier, &n, out); err != nil {
				failed = err
				s.Close()
				return false
			}
		}
		return true
	})
	if n != (takeOverCount{}) {
		m.log.Printf("took over %d forwarded connections in %v, %d refused by the policy, %d the firewall did not see open",
			n.taken, time.Since(start).Round(time.Millisecond), n.refused, n.unseen)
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
