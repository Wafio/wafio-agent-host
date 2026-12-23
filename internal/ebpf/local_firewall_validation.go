package ebpf

import (
	"errors"
	"fmt"
	"log"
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
// force: the guard is there so that a change takes no SSH access away. When
// the policy in force opens none of in.SSHPorts, the change is accepted with a
// warning, provided it keeps one of the other SSH ports that are open now.
func judgeRefusedSSH(r firewallStateReader, in FirewallSafetyInput, exemptions bool, refusal error) ([]FirewallWarning, error) {
	if !sshRefusal(refusal) {
		return nil, refusal
	}
	inForce, env, err := liveSafetyInput(r, localFirewallChange{})
	if err != nil {
		return nil, refusal
	}
	guarded := guardedSSHPorts(in.SSHPorts)
	if slices.ContainsFunc(guarded, func(p uint16) bool { return opensSSH(inForce, p) }) {
		return nil, refusal
	}
	in.SSHPorts = nil
	for _, p := range env.NamedSSHPorts {
		if opensSSH(inForce, p) {
			in.SSHPorts = append(in.SSHPorts, p)
		}
	}
	if len(in.SSHPorts) == 0 {
		// No SSH access to lose: any port the policy opens satisfies the
		// guard, and the rest of the policy is still checked.
		for _, rule := range in.PortPolicies {
			if rule.Action == "allow" {
				in.SSHPorts = append(in.SSHPorts, rule.Port)
			}
		}
	}
	warnings, err := ValidateHostFirewall(in, exemptions)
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

func sshRefusal(err error) bool {
	return errors.Is(err, hostpolicy.ErrIngressDenyNeedsAllow) || errors.Is(err, hostpolicy.ErrWildcardBlockNeedsAllowlist)
}

func guardedSSHPorts(detected []uint16) []uint16 {
	if len(detected) == 0 {
		return []uint16{hostpolicy.DefaultSSHPort}
	}
	return detected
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
	if err != nil || slices.ContainsFunc(guardedSSHPorts(env.SSHPorts), opens) {
		return env.SSHPorts
	}
	ports := slices.Clone(guardedSSHPorts(env.SSHPorts))
	for _, p := range others {
		if opens(p) {
			ports = append(ports, p)
		}
	}
	if len(ports) == len(guardedSSHPorts(env.SSHPorts)) {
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
