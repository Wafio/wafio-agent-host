package ebpf

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// Local-API firewall writes run the same lockout guard as the gRPC
// desired-state path and the control plane (ValidateHostFirewall): it
// judges the whole state the write would produce (live config, port-policy
// config and rules, allowlist and live wildcard blocks, with the change
// applied), plus the host's SSH listeners and dataplane capabilities. A write
// that would lock the host out is refused before it touches a map.

// localPortPolicyScan bounds the rule read; it matches the desired-state
// snapshot limit (validateEBPFState) and the port policy map capacity.
const localPortPolicyScan = 4096

// localAllowlistScan bounds the allowlist read: both families' tries
// (MAX_ALLOW_PREFIXES each), so IPv6 escape hatches are seen behind a full
// IPv4 trie.
const localAllowlistScan = 2 * maxAllowPrefixes

// firewallStateReader is the slice of *Manager the lockout check reads.
type firewallStateReader interface {
	GetFullConfig() (*FullConfigAPI, error)
	GetPortPolicyConfig() (*PortPolicyConfigAPI, error)
	ListPortPolicies(limit int) ([]PortPolicyAPI, error)
	ListAllowlist(limit int) ([]AllowlistEntry, error)
	LiveBlocks() ([]BlocklistEntry, []EgressBlocklistEntry, error)
	HostFirewallEnv() HostFirewallEnv
}

// localFirewallChange is one local write. Nil fields keep the live value.
type localFirewallChange struct {
	config      *FullConfigAPI
	policy      *PortPolicyConfigAPI
	upserts     []PortPolicyAPI // added or replaced rules, same key = replace
	remove      *PortPolicyAPI  // key (port/proto/direction) of a removed rule
	blockAdd    []IPEntry       // ingress blocklist additions
	egressAdd   []IPEntry       // egress blocklist additions
	allowAdd    []IPEntry       // allowlist additions with their ports (same prefix = replace)
	allowRemove []string        // allowlist removals
}

// validateLocalFirewallChange refuses a local write that would lock the host
// out and returns the lockout-check warnings of an accepted one. Reading the
// live state fails closed: an unreadable state refuses the write rather than
// skipping the check.
func validateLocalFirewallChange(r firewallStateReader, ch localFirewallChange) ([]FirewallWarning, error) {
	// The IP jail blocks one address at a time, and often. Such a write asks
	// nothing of the SSH port, so it keeps the cached listeners.
	oneAddress := func(e IPEntry) bool {
		_, err := netip.ParseAddr(strings.TrimSpace(e.IP))
		return err == nil
	}
	if len(ch.blockAdd) == 0 || !all(ch.blockAdd, oneAddress) {
		ForgetSSHPorts()
	}
	in, env, err := liveSafetyInput(r, ch)
	if err != nil {
		return nil, err
	}
	warnings, err := ValidateHostFirewall(in, env.Exemptions)
	if err != nil {
		return judgeRefusedSSH(r, in, env.Exemptions, err)
	}
	return warnings, nil
}

// liveSafetyInput is what the lockout guard judges for the live state with ch
// applied.
func liveSafetyInput(r firewallStateReader, ch localFirewallChange) (FirewallSafetyInput, HostFirewallEnv, error) {
	var none FirewallSafetyInput
	var env HostFirewallEnv
	policy := ch.policy
	if policy == nil {
		live, err := r.GetPortPolicyConfig()
		if err != nil {
			return none, env, err
		}
		policy = live
	}
	cfg := ch.config
	if cfg == nil {
		live, err := r.GetFullConfig()
		if err != nil {
			return none, env, err
		}
		cfg = live
	}
	rules, err := r.ListPortPolicies(localPortPolicyScan)
	if err != nil {
		return none, env, err
	}
	rules = applyPortPolicyChange(rules, ch.upserts, ch.remove)
	allow, err := r.ListAllowlist(localAllowlistScan)
	if err != nil {
		return none, env, err
	}
	now := time.Now()
	// The allowlist lists one entry per prefix, with its ports:
	// removed and re-added entries are matched by the prefixes they occupy.
	// A re-add replaces the prefix's deadline and ports, so re-adding the
	// escape hatch with a TTL, or scoped to ports that miss SSH, is judged as
	// the entry it becomes (it used to skip the check).
	if len(ch.allowRemove) > 0 || len(ch.allowAdd) > 0 {
		gone := map[string]bool{}
		for _, ip := range ch.allowRemove {
			keys, err := IPListKeys(ip)
			if err != nil {
				gone[strings.TrimSpace(ip)] = true
				continue
			}
			for _, k := range keys {
				gone[k] = true
			}
		}
		for _, e := range ch.allowAdd {
			keys, err := IPListKeys(e.IP)
			if err != nil {
				return none, env, err
			}
			for _, k := range keys {
				gone[k] = true
			}
		}
		kept := allow[:0:0]
		for _, e := range allow {
			if !gone[canonicalIPKey(e.IP)] {
				kept = append(kept, e)
			}
		}
		for _, e := range ch.allowAdd {
			kept = append(kept, AllowlistEntry{IP: e.IP, ExpiresAt: ttlExpiry(e.TTLMs, now), Ports: e.Ports})
		}
		allow = kept
	}
	block, egress, err := r.LiveBlocks()
	if err != nil {
		return none, env, err
	}
	for _, e := range ch.blockAdd {
		block = append(block, BlocklistEntry{IP: e.IP, ExpiresAt: ttlExpiry(e.TTLMs, now)})
	}
	for _, e := range ch.egressAdd {
		egress = append(egress, EgressBlocklistEntry{IP: e.IP, ExpiresAt: ttlExpiry(e.TTLMs, now)})
	}
	env = r.HostFirewallEnv()
	in := FirewallSafetyInput{
		Config:               cfg,
		PortPolicyConfig:     policy,
		PortPolicies:         rules,
		Blocklist:            block,
		Allowlist:            allow,
		EgressBlocklist:      egress,
		SSHPorts:             env.SSHPorts,
		ControlPlanePort:     env.ControlPlanePort,
		ControlPlaneUnpinned: env.ControlPlaneUnpinned,
		Now:                  now,
	}
	// The live geo mode comes from the control plane (the local API cannot
	// switch it); a live allow mode was acknowledged when it was applied,
	// and a local write must not take away what it relies on (conntrack).
	if g, ok := r.(geoStateReader); ok {
		geo := g.GeoState()
		in.GeoMode = geo.Mode
		in.GeoAllowed = geo.Countries
		in.GeoAllowAcknowledged = true
	}
	return in, env, nil
}

// AcceptRefusedSSH is the last word on a policy that the lockout guard refused
// with refusal (judgeRefusedSSH).
func (m *Manager) AcceptRefusedSSH(in FirewallSafetyInput, exemptions bool, refusal error) ([]FirewallWarning, error) {
	return judgeRefusedSSH(m, in, exemptions, refusal)
}

// judgeRefusedSSH judges a policy the guard refused against the policy in
// force. The guard is there so that a change takes no SSH access away. When the
// policy in force already opens none of in.SSHPorts, the change is accepted with
// a warning:
//   - if it keeps open another SSH port that is open now, as any one listed
//     port satisfied the guard in v2.3.0;
//   - without such a port, if it takes away nothing that lets SSH in, as far as
//     the rules say (keepsSSH).
//
// Either way it brings no block wider than an operator's choice of addresses.
// What cannot be decided stays refused: no SSH port found, or a policy in force
// that does not drop by default.
func judgeRefusedSSH(r firewallStateReader, in FirewallSafetyInput, exemptions bool, refusal error) ([]FirewallWarning, error) {
	if !sshRefusal(refusal) || len(in.SSHPorts) == 0 {
		return nil, refusal
	}
	inForce, env, err := liveSafetyInput(r, localFirewallChange{})
	if err != nil || !enforcesIngressDeny(inForce) {
		return nil, refusal
	}
	guarded := in.SSHPorts
	if slices.ContainsFunc(guarded, func(p uint16) bool { return opensSSH(inForce, p) }) {
		return nil, refusal
	}
	if addsWideBlock(inForce.Blocklist, in.Blocklist, inForce.Now) ||
		addsWideBlock(partialEgress(inForce.EgressBlocklist), partialEgress(in.EgressBlocklist), inForce.Now) {
		return nil, refusal
	}
	next := in
	next.SSHPorts = nil
	for _, p := range env.NamedSSHPorts {
		if opensSSH(inForce, p) {
			next.SSHPorts = append(next.SSHPorts, p)
		}
	}
	if len(next.SSHPorts) == 0 {
		if !keepsSSH(inForce, in, slices.Concat(guarded, env.NamedSSHPorts)) {
			return nil, refusal
		}
		// Nothing that lets SSH in goes, so a named port or any port the
		// policy opens satisfies the guard, and the rest of the policy is
		// still checked.
		next.SSHPorts = slices.Clone(env.NamedSSHPorts)
		for _, rule := range in.PortPolicies {
			if rule.Action == "allow" {
				next.SSHPorts = append(next.SSHPorts, rule.Port)
			}
		}
	}
	warnings, err := ValidateHostFirewall(next, exemptions)
	if err != nil {
		return nil, refusal
	}
	code, _ := FirewallErrorCode(refusal)
	ports := make([]string, len(guarded))
	for i, p := range guarded {
		ports[i] = fmt.Sprintf("%d/tcp", p)
	}
	return append(warnings, FirewallWarning{Code: code, Message: fmt.Sprintf(
		"the policy does not open %s, where SSH listens, and the policy in force does not either, so it is applied; allow that port in the policy",
		strings.Join(ports, " or "))}), nil
}

// enforcesIngressDeny reports whether the dataplane drops by default what no
// rule of state lets in.
func enforcesIngressDeny(state FirewallSafetyInput) bool {
	c, p := state.Config, state.PortPolicyConfig
	return c != nil && c.Global.Enabled && !c.Global.MonitorOnly && p != nil && p.Enabled && p.DefaultIngress == "deny"
}

// keepsSSH reports whether next lets in over SSH whoever was lets in, as far as
// the rules say: the port rules for ports and the allowlist lose nothing, and
// next brings no tighter geo allow mode.
func keepsSSH(was, next FirewallSafetyInput, ports []uint16) bool {
	now := was.Now
	return keepsPortRules(was.PortPolicies, next.PortPolicies, ports, now) &&
		keepsAllowlist(was.Allowlist, next.Allowlist, now) &&
		!tightensGeoAllow(was, next)
}

// keepsPortRules: every live rule that lets one of ports in stays at least as
// long, and no rule that drops one of them starts or lasts longer.
func keepsPortRules(was, next []PortPolicyAPI, ports []uint16, now time.Time) bool {
	// One rule per map slot, as the maps hold them: the last one wins.
	slots := func(rules []PortPolicyAPI) map[portPolicyMapKey]PortPolicyAPI {
		m := map[portPolicyMapKey]PortPolicyAPI{}
		for _, p := range rules {
			if k := portPolicyKey(p); k.direction != "egress" && slices.Contains(ports, p.Port) {
				m[k] = p
			}
		}
		return m
	}
	before, after := slots(was), slots(next)
	for k, r := range before {
		until, expiring, expired := hostpolicy.PortPolicyDeadline(r, now)
		if r.Action == "drop" || expired {
			continue
		}
		n, ok := after[k]
		if !ok || n.Action == "drop" {
			return false
		}
		if nUntil, nExpiring, _ := hostpolicy.PortPolicyDeadline(n, now); nExpiring && (!expiring || endsSooner(nUntil, until)) {
			return false
		}
	}
	for k, n := range after {
		until, expiring, expired := hostpolicy.PortPolicyDeadline(n, now)
		if n.Action != "drop" || expired {
			continue
		}
		// A lapsed drop rule that is written again is a new one.
		b, ok := before[k]
		bUntil, bExpiring, bExpired := hostpolicy.PortPolicyDeadline(b, now)
		if !ok || b.Action != "drop" || bExpired || bExpiring && (!expiring || endsSooner(bUntil, until)) {
			return false
		}
	}
	return true
}

// endsSooner allows for the rounding of a deadline written again.
func endsSooner(next, was time.Time) bool { return next.Before(was.Add(-time.Minute)) }

// keepsAllowlist: every live entry stays, with each of its prefixes, at least
// as long and for at least its ports.
func keepsAllowlist(was, next []AllowlistEntry, now time.Time) bool {
	kept := map[string][]AllowlistEntry{}
	for _, e := range next {
		keys, err := IPListKeys(e.IP)
		if err != nil {
			continue
		}
		for _, k := range keys {
			kept[k] = append(kept[k], e)
		}
	}
	for _, a := range was {
		if a.ExpiresAt != nil && !a.ExpiresAt.After(now) {
			continue
		}
		keys, err := IPListKeys(a.IP)
		if err != nil {
			return false
		}
		for _, k := range keys {
			if !slices.ContainsFunc(kept[k], func(n AllowlistEntry) bool {
				lasts := n.ExpiresAt == nil || a.ExpiresAt != nil && !endsSooner(*n.ExpiresAt, *a.ExpiresAt)
				return lasts && coversScopes(n.Ports, a.Ports)
			}) {
				return false
			}
		}
	}
	return true
}

// coversScopes reports whether an entry scoped to next admits all that one
// scoped to was admits; no scope means every port.
func coversScopes(next, was []PortScope) bool {
	if len(next) == 0 {
		return true
	}
	n, errNext := hostpolicy.NormalizePortScopes(next)
	w, errWas := hostpolicy.NormalizePortScopes(was)
	if errNext != nil || errWas != nil || len(w) == 0 {
		return false
	}
	return !slices.ContainsFunc(w, func(r PortScope) bool {
		return !slices.ContainsFunc(n, func(c PortScope) bool {
			return (c.Proto == r.Proto || c.Proto == "any") && c.From <= r.From && c.To >= r.To
		})
	})
}

// The widest block that is still an operator's own choice of addresses: an
// IPv4 /8 or an IPv6 /16.
const (
	widestBlockV4 = 8
	widestBlockV6 = 16
)

// addsWideBlock reports whether next brings a new or longer block wider than
// that, or blocks that now cover half a family or more.
func addsWideBlock(was, next []BlocklistEntry, now time.Time) bool {
	live := func(b BlocklistEntry) bool { return b.ExpiresAt == nil || b.ExpiresAt.After(now) }
	had := map[netip.Prefix]*time.Time{}
	for _, b := range was {
		if prefixes, err := IPListPrefixes(b.IP); err == nil && live(b) {
			for _, p := range prefixes {
				had[p] = b.ExpiresAt
			}
		}
	}
	var added []BlocklistEntry
	for _, b := range next {
		if !live(b) {
			continue
		}
		prefixes, err := IPListPrefixes(b.IP)
		if err != nil {
			return true
		}
		for _, p := range prefixes {
			if until, ok := had[p]; ok && (until == nil || b.ExpiresAt != nil && !endsSooner(*until, *b.ExpiresAt)) {
				continue
			}
			widest := widestBlockV6
			if p.Addr().Is4() {
				widest = widestBlockV4
			}
			if p.Bits() < widest {
				return true
			}
			added = append(added, BlocklistEntry{IP: p.String(), ExpiresAt: b.ExpiresAt})
		}
	}
	half := func(block []BlocklistEntry) bool {
		_, err := hostpolicy.ValidateFirewallSafety(FirewallSafetyInput{
			Config: &FullConfigAPI{Global: GlobalConfigAPI{EnableConntrack: true}}, Blocklist: block})
		return errors.Is(err, hostpolicy.ErrWildcardBlockNeedsAllowlist)
	}
	return half(added) || half(next) && !half(was)
}

// partialEgress is the egress entries that cut the replies of an SSH session
// too: all but the whole-family ones, which spare them.
func partialEgress(entries []EgressBlocklistEntry) []BlocklistEntry {
	var out []BlocklistEntry
	for _, e := range entries {
		prefixes, err := IPListPrefixes(e.IP)
		if err == nil && all(prefixes, func(p netip.Prefix) bool { return p.Bits() == 0 }) {
			continue
		}
		out = append(out, BlocklistEntry(e))
	}
	return out
}

// all reports whether every element of s satisfies f.
func all[T any](s []T, f func(T) bool) bool {
	return !slices.ContainsFunc(s, func(v T) bool { return !f(v) })
}

// tightensGeoAllow reports whether next admits fewer countries than was.
func tightensGeoAllow(was, next FirewallSafetyInput) bool {
	if !next.GeoAllowActive() {
		return false
	}
	return !was.GeoAllowActive() || slices.ContainsFunc(was.GeoAllowed, func(c string) bool {
		return !slices.ContainsFunc(next.GeoAllowed, func(n string) bool { return strings.EqualFold(n, c) })
	})
}

func sshRefusal(err error) bool {
	return errors.Is(err, hostpolicy.ErrIngressDenyNeedsAllow) || errors.Is(err, hostpolicy.ErrWildcardBlockNeedsAllowlist)
}

// opensSSH reports whether the policy in force keeps port reachable as the
// guard judges it.
func opensSSH(inForce FirewallSafetyInput, port uint16) bool {
	inForce.SSHPorts = []uint16{port}
	_, err := hostpolicy.ValidateFirewallSafety(inForce)
	return !sshRefusal(err)
}

// ReportedSSHPorts is ssh_ports of the host info, which the lockout guard of
// the control plane reads.
func (m *Manager) ReportedSSHPorts() []uint16 { return reportedSSHPorts(m) }

// reportedSSHPorts returns the guarded ports. When the policy in force opens
// none of them, the other SSH ports it does open are added, so that the
// control plane does not refuse an edit that this agent accepts.
func reportedSSHPorts(r firewallStateReader) []uint16 {
	env := r.HostFirewallEnv()
	others := slices.DeleteFunc(slices.Clone(env.NamedSSHPorts), func(p uint16) bool { return slices.Contains(env.SSHPorts, p) })
	if len(others) == 0 {
		return env.SSHPorts
	}
	inForce, _, err := liveSafetyInput(r, localFirewallChange{})
	opens := func(p uint16) bool { return opensSSH(inForce, p) }
	if err != nil || len(env.SSHPorts) == 0 || !enforcesIngressDeny(inForce) || slices.ContainsFunc(env.SSHPorts, opens) {
		return env.SSHPorts
	}
	ports := slices.Clone(env.SSHPorts)
	for _, p := range others {
		if opens(p) {
			ports = append(ports, p)
		}
	}
	if len(ports) == len(env.SSHPorts) {
		return env.SSHPorts
	}
	slices.Sort(ports)
	return ports
}

// geoStateReader is the optional part of firewallStateReader that reports
// the live geo mode (*Manager implements it).
type geoStateReader interface {
	GeoState() GeoRangeState
}

// maxTTLMs bounds a ttl_ms: far past any real deadline, and small enough that
// neither a wall-clock nor a kernel-clock deadline wraps.
const maxTTLMs = int64(100 * 365 * 24 * time.Hour / time.Millisecond)

func ttlExpiry(ttlMs int64, now time.Time) *time.Time {
	if ttlMs <= 0 {
		return nil
	}
	exp := now.Add(time.Duration(min(ttlMs, maxTTLMs)) * time.Millisecond)
	return &exp
}

type portPolicyMapKey struct {
	port      uint16
	proto     string
	direction string
}

// portPolicyKey mirrors the BPF map key: the protocol of a rule with port 0 goes by
// one name however it was written, unknown protocols collapse to "any"
// and unknown directions to "ingress", exactly as AddPortPolicy stores them
// (protoStringToNum / directionStringToNum in manager.go).
func portPolicyKey(p PortPolicyAPI) portPolicyMapKey {
	k := portPolicyMapKey{port: p.Port, proto: "any", direction: "ingress"}
	switch p.Proto {
	case "tcp", "udp":
		k.proto = p.Proto
	default:
		if n, ok := hostpolicy.RuleProtocolNumber(p.Proto); ok {
			k.proto = hostpolicy.RuleProtocolName(n)
		}
	}
	switch p.Direction {
	case "egress", "both":
		k.direction = p.Direction
	}
	return k
}

func applyPortPolicyChange(rules, upserts []PortPolicyAPI, remove *PortPolicyAPI) []PortPolicyAPI {
	out := make([]PortPolicyAPI, 0, len(rules)+len(upserts))
	drop := map[portPolicyMapKey]bool{}
	for _, u := range upserts {
		drop[portPolicyKey(u)] = true
	}
	if remove != nil {
		drop[portPolicyKey(*remove)] = true
	}
	for _, r := range rules {
		if !drop[portPolicyKey(r)] {
			out = append(out, r)
		}
	}
	// A later upsert with the same key wins, as sequential map updates do.
	last := map[portPolicyMapKey]int{}
	for i, u := range upserts {
		last[portPolicyKey(u)] = i
	}
	for i, u := range upserts {
		if last[portPolicyKey(u)] == i {
			out = append(out, u)
		}
	}
	return out
}

// firewallWriteMu serialises firewall writes that validate against live
// state and then apply: the local API and the gRPC desired-state apply both
// hold it across check + write, so no write lands between another write's
// lockout check and its apply.
var firewallWriteMu sync.Mutex

// LockFirewallWrites takes the firewall write lock and returns its release.
func LockFirewallWrites() func() {
	firewallWriteMu.Lock()
	return firewallWriteMu.Unlock
}

// maxPortPolicies is the port policy map capacity (MAX_PORT_POLICIES in
// bpf/wafio_common.h).
const maxPortPolicies = 4096

// ErrPortPolicyBatch reports a port policy batch that was not applied: it
// would overflow the map, or a rule write failed and the batch was rolled
// back.
var ErrPortPolicyBatch = errors.New("port policy batch not applied")

// portPolicyWriter is the slice of *Manager a local port policy batch uses.
type portPolicyWriter interface {
	firewallStateReader
	AddPortPolicy(api PortPolicyAPI) error
	RemovePortPolicy(port uint16, proto, direction string) error
}

// applyLocalPortPolicies writes a batch of port policy rules all-or-nothing.
// Under the firewall write lock it runs the lockout check on the resulting
// state, checks map capacity, writes allow rules before the others (so a
// failure can never leave a deny without the allow written with it), and on
// any write failure restores every rule it already changed. Returns the
// number of rules written.
func applyLocalPortPolicies(w portPolicyWriter, upserts []PortPolicyAPI) (int, error) {
	defer LockFirewallWrites()()
	if len(upserts) == 0 {
		return 0, nil
	}
	// One write per map key, the last in the request (as sequential map
	// updates would): the allow-first write order below must not change
	// which rule a key ends up with (a batch "drop 22, allow
	// 22" was validated as allow but written allow-then-drop).
	upserts = lastPerKey(upserts)
	if _, err := validateLocalFirewallChange(w, localFirewallChange{upserts: upserts}); err != nil {
		return 0, err
	}
	live, err := w.ListPortPolicies(maxPortPolicies + 1)
	if err != nil {
		return 0, err
	}
	prev := make(map[portPolicyMapKey]PortPolicyAPI, len(live))
	for _, r := range live {
		prev[portPolicyKey(r)] = r
	}
	newKeys := map[portPolicyMapKey]bool{}
	for _, u := range upserts {
		if _, ok := prev[portPolicyKey(u)]; !ok {
			newKeys[portPolicyKey(u)] = true
		}
	}
	if len(live)+len(newKeys) > maxPortPolicies {
		return 0, fmt.Errorf("%w: port policy map would exceed %d rules", ErrPortPolicyBatch, maxPortPolicies)
	}

	// Allow rules first; the relative order within each group is kept, so a
	// later rule for the same key still wins.
	ordered := make([]PortPolicyAPI, 0, len(upserts))
	for _, u := range upserts {
		if u.Action == "allow" {
			ordered = append(ordered, u)
		}
	}
	for _, u := range upserts {
		if u.Action != "allow" {
			ordered = append(ordered, u)
		}
	}
	var touched []portPolicyMapKey
	seen := map[portPolicyMapKey]bool{}
	for _, u := range ordered {
		if err := w.AddPortPolicy(u); err != nil {
			rollbackPortPolicies(w, touched, prev)
			return 0, fmt.Errorf("%w: rule %d/%s/%s: %v", ErrPortPolicyBatch, u.Port, u.Proto, u.Direction, err)
		}
		if k := portPolicyKey(u); !seen[k] {
			seen[k] = true
			touched = append(touched, k)
		}
	}
	return len(ordered), nil
}

// lastPerKey keeps, for each map key, the last rule of the request, in
// request order.
func lastPerKey(upserts []PortPolicyAPI) []PortPolicyAPI {
	last := make(map[portPolicyMapKey]int, len(upserts))
	for i, u := range upserts {
		last[portPolicyKey(u)] = i
	}
	out := make([]PortPolicyAPI, 0, len(last))
	for i, u := range upserts {
		if last[portPolicyKey(u)] == i {
			out = append(out, u)
		}
	}
	return out
}

// rollbackPortPolicies restores each touched key to its state before the
// batch: the previous rule (remaining TTL kept) or no rule.
func rollbackPortPolicies(w portPolicyWriter, touched []portPolicyMapKey, prev map[portPolicyMapKey]PortPolicyAPI) {
	// Restore in reverse so allow rules (written first) are restored last.
	for i := len(touched) - 1; i >= 0; i-- {
		k := touched[i]
		old, existed := prev[k]
		var err error
		if existed {
			old.TTLMs = 0
			if old.ExpiresAt != "" {
				if exp, perr := time.Parse(time.RFC3339, old.ExpiresAt); perr == nil {
					old.TTLMs = max(time.Until(exp).Milliseconds(), 1)
				}
			}
			err = w.AddPortPolicy(old)
		} else {
			err = w.RemovePortPolicy(k.port, k.proto, k.direction)
		}
		if err != nil {
			log.Printf("[ebpf] local API: port policy rollback %d/%s/%s failed: %v", k.port, k.proto, k.direction, err)
		}
	}
}

// portPolicyReplacer is the slice of *Manager ReplacePortPolicies uses.
type portPolicyReplacer interface {
	ListPortPolicies(limit int) ([]PortPolicyAPI, error)
	AddPortPolicy(api PortPolicyAPI) error
	RemovePortPolicy(port uint16, proto, direction string) error
}

// ReplacePortPolicies makes the port policy table equal to desired without a
// window in which a rule that stays is missing. Removing every rule
// and adding the new set back (what the push used to do) left the default
// deny on with no allow rules for the length of the swap, so a new SYN to an
// allowed port, or an established session that no conntrack entry covers,
// was dropped mid-push. Here:
//
//  1. every rule is validated before any write (nothing changes on an
//     invalid one);
//  2. desired rules are upserted in place (a map update keeps hit_count),
//     allow rules before the others;
//  3. stale rules that do not allow (drop, log) go next, and only then the
//     stale allow rules, so a deny switched on by this push never meets a
//     hole where its allow used to be, and a deny that only changes key
//     (80/tcp/ingress -> 80/any/both) is covered by its successor before its
//     predecessor goes;
//  4. only when the table has no room for the new keys beside the stale rules
//     (peak above the cap) do the stale non-allow rules go first, which only
//     loosens the policy.
//
// An upsert error returns at once and keeps the stale allow rules. The caller
// holds LockFirewallWrites (the agent's applyEBPFState does) and applies the
// port policy config after this returns.
func (m *Manager) ReplacePortPolicies(desired []PortPolicyAPI) error {
	return replacePortPolicies(m, desired)
}

func replacePortPolicies(w portPolicyReplacer, desired []PortPolicyAPI) error {
	desired = lastPerKey(desired)
	for _, d := range desired {
		if err := ValidatePortPolicyRule(d); err != nil {
			return err
		}
	}
	live, err := w.ListPortPolicies(maxPortPolicies + 1)
	if err != nil {
		return err
	}
	if len(live) > maxPortPolicies {
		return fmt.Errorf("%w: port policy map holds more than %d rules", ErrPortPolicyBatch, maxPortPolicies)
	}
	want := make(map[portPolicyMapKey]bool, len(desired))
	for _, d := range desired {
		want[portPolicyKey(d)] = true
	}
	var staleDeny, staleAllow []PortPolicyAPI
	liveKeys := make(map[portPolicyMapKey]bool, len(live))
	for _, r := range live {
		k := portPolicyKey(r)
		liveKeys[k] = true
		switch {
		case want[k]:
		case r.Action == "allow":
			staleAllow = append(staleAllow, r)
		default:
			staleDeny = append(staleDeny, r)
		}
	}
	newKeys := 0
	for k := range want {
		if !liveKeys[k] {
			newKeys++
		}
	}
	// With every stale rule still in place the table peaks at live + new
	// keys; when that does not fit, the stale non-allow rules go first (the
	// only loosening step) and the peak is what remains after them.
	staleDenyFirst := len(live)+newKeys > maxPortPolicies
	if staleDenyFirst && len(live)-len(staleDeny)+newKeys > maxPortPolicies {
		return fmt.Errorf("%w: port policy map would exceed %d rules", ErrPortPolicyBatch, maxPortPolicies)
	}

	remove := func(rules []PortPolicyAPI) error {
		for _, r := range rules {
			if err := w.RemovePortPolicy(r.Port, r.Proto, r.Direction); err != nil && !isKeyNotExist(err) {
				return err
			}
		}
		return nil
	}
	if staleDenyFirst {
		if err := remove(staleDeny); err != nil {
			return err
		}
	}
	for _, d := range desired {
		if d.Action == "allow" {
			if err := w.AddPortPolicy(d); err != nil {
				return err
			}
		}
	}
	for _, d := range desired {
		if d.Action != "allow" {
			if err := w.AddPortPolicy(d); err != nil {
				return err
			}
		}
	}
	if !staleDenyFirst {
		if err := remove(staleDeny); err != nil {
			return err
		}
	}
	return remove(staleAllow)
}
