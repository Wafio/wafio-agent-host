package ebpf

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// A change that the guard refuses is taken only when nothing that lets SSH in
// is lost: what the check cannot decide stays refused.
func TestRefusedChangeKeepsSSHAccess(t *testing.T) {
	conntrack := &FullConfigAPI{Global: GlobalConfigAPI{Enabled: true, EnableConntrack: true}}
	monitor := &FullConfigAPI{Global: GlobalConfigAPI{Enabled: true, MonitorOnly: true, EnableConntrack: true}}
	denyAll := &PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"}
	allow := func(port uint16) PortPolicyAPI {
		return PortPolicyAPI{Port: port, Proto: "tcp", Direction: "ingress", Action: "allow"}
	}
	drop := PortPolicyAPI{Port: 2222, Proto: "tcp", Direction: "ingress", Action: "drop"}
	admin := AllowlistEntry{IP: "203.0.113.5/32"}
	soon, later := time.Now().Add(10*time.Minute), time.Now().Add(time.Hour)
	until := func(at time.Time) []AllowlistEntry { return []AllowlistEntry{{IP: admin.IP, ExpiresAt: &at}} }
	temporary := allow(2222)
	temporary.ExpiresAt = soon.Format(time.RFC3339)
	on2222 := HostFirewallEnv{Exemptions: true, SSHPorts: []uint16{2222}, NamedSSHPorts: []uint16{2222}}
	notRunning := HostFirewallEnv{Exemptions: true}
	second := HostFirewallEnv{Exemptions: true, SSHPorts: []uint16{22}, NamedSSHPorts: []uint16{22, 2222}}
	logged := func(port uint16) PortPolicyAPI {
		r := allow(port)
		r.Action = "log"
		return r
	}
	scoped := []AllowlistEntry{{IP: admin.IP, Ports: []PortScope{{Proto: "tcp", From: 2222}}}}
	everyone := []BlocklistEntry{{IP: "0.0.0.0/0"}}
	geoCfg := &FullConfigAPI{Global: GlobalConfigAPI{Enabled: true, EnableConntrack: true, EnableGeoblock: true}}
	// SSH comes in on 2222 through a rule that ends, so no port is open for good.
	ending := []PortPolicyAPI{temporary, allow(80)}
	dropOn2222 := func(until time.Time) PortPolicyAPI {
		r := drop
		if !until.IsZero() {
			r.ExpiresAt = until.Format(time.RFC3339)
		}
		return r
	}
	anyProto := temporary
	anyProto.Proto = "any"
	dropped := func(until time.Time) []PortPolicyAPI { return []PortPolicyAPI{anyProto, dropOn2222(until)} }
	// root's sshd on 22, a user's on 2222, and a policy that opens 2222.
	user := fakeFirewallState{cfg: geoCfg, policy: denyAll, rules: []PortPolicyAPI{allow(2222)}, allow: []AllowlistEntry{admin}, env: second}
	userWith := func(edit func(*fakeFirewallState)) fakeFirewallState {
		s := user
		edit(&s)
		return s
	}
	blocked := func(ip string) fakeFirewallState {
		return fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, block: []BlocklistEntry{{IP: ip}}}
	}
	leaving := func(ip string) fakeFirewallState {
		return fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, egress: []EgressBlocklistEntry{{IP: ip}}}
	}
	plain := fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, env: on2222}
	for _, tc := range []struct {
		name      string
		was, next fakeFirewallState
		accept    bool
	}{
		{"monitor only, switched to enforce after sshd moved",
			fakeFirewallState{cfg: monitor, policy: denyAll, rules: []PortPolicyAPI{allow(22)}, env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(22)}}, false},
		{"the allowlist entry SSH comes in through is removed",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, allow: []AllowlistEntry{admin}, env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}}, false},
		{"the rule goes while sshd is not running",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(2222), allow(80)}, env: notRunning},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}}, false},
		{"the allowlist entry stays, spelled another way",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, allow: []AllowlistEntry{admin}, env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80), allow(443)}, allow: []AllowlistEntry{{IP: "203.0.113.5"}}}, true},
		{"the allowlist entry is narrowed to another port",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, allow: []AllowlistEntry{admin}, env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, allow: []AllowlistEntry{{IP: admin.IP, Ports: []PortScope{{Proto: "tcp", From: 443}}}}}, false},
		{"a new rule drops the SSH port",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, allow: []AllowlistEntry{admin}, env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80), drop}, allow: []AllowlistEntry{admin}}, false},
		{"half of IPv4 is blocked",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, allow: []AllowlistEntry{admin}, env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, allow: []AllowlistEntry{admin}, block: []BlocklistEntry{{IP: "0.0.0.0/1"}}}, false},
		{"a temporary allowlist entry ends sooner",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, allow: until(later), env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, allow: until(soon)}, false},
		{"the rule for a second SSH port gets a deadline",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(2222)}, env: HostFirewallEnv{Exemptions: true, SSHPorts: []uint16{22}, NamedSSHPorts: []uint16{22, 2222}}},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{temporary}}, false},
		// The guard counts ALLOW rules only, so these stay as the release
		// that refused them.
		{"the SSH port's rule becomes a log rule",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(22)}, env: HostFirewallEnv{Exemptions: true, SSHPorts: []uint16{22}}},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{logged(22), allow(80)}}, false},
		{"the second SSH port's rule becomes a log rule",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(2222)}, env: second},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{logged(2222), allow(80)}}, false},
		{"a rule for 22 while the way past a full block is for 2222",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(2222)}, allow: scoped, block: everyone, env: second},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(2222), allow(22)}, allow: scoped, block: everyone}, true},
		{"an address is blocked",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: []PortPolicyAPI{allow(80)}, block: []BlocklistEntry{{IP: "198.51.100.9"}}}, true},
		{"another SSH port stays open: an allowlist entry is removed",
			user, userWith(func(s *fakeFirewallState) { s.allow = nil }), true},
		{"another SSH port stays open: the closed one gets a drop rule",
			user, userWith(func(s *fakeFirewallState) {
				s.rules = []PortPolicyAPI{allow(2222), {Port: 22, Proto: "tcp", Direction: "ingress", Action: "drop"}}
			}), true},
		{"another SSH port stays open: geo allow mode is turned on",
			user, userWith(func(s *fakeFirewallState) { s.geoMode, s.geo = "allow", []string{"ID"} }), true},
		{"a half block gets its way past for the second SSH port",
			fakeFirewallState{cfg: conntrack, policy: denyAll, block: []BlocklistEntry{{IP: "128.0.0.0/1"}}, env: second},
			fakeFirewallState{cfg: conntrack, policy: &PortPolicyConfigAPI{Enabled: true, DefaultIngress: "allow", DefaultEgress: "allow"},
				block: []BlocklistEntry{{IP: "128.0.0.0/1"}}, allow: scoped}, true},
		{"the other SSH port is closed",
			user, userWith(func(s *fakeFirewallState) { s.rules = []PortPolicyAPI{allow(80)} }), false},
		{"root's open port is closed while a user's stays",
			userWith(func(s *fakeFirewallState) { s.rules = []PortPolicyAPI{allow(22), allow(2222)} }), user, false},
		{"all public IPv6 is blocked beside an open port",
			user, userWith(func(s *fakeFirewallState) { s.block = []BlocklistEntry{{IP: "2000::/3"}} }), false},
		{"all public IPv6 is blocked", plain, blocked("2000::/3"), false},
		{"an eighth of IPv4 is blocked", plain, blocked("192.0.0.0/3"), false},
		{"a range that holds a wide block", plain, blocked("1.0.0.0-99.255.255.255"), false},
		{"an IPv4 /8 is blocked", plain, blocked("9.0.0.0/8"), true},
		{"an IPv6 /16 is blocked", plain, blocked("2600::/16"), true},
		{"a wide block that was there stays", blocked("2000::/3").with(on2222), blocked("2000::/3"), true},
		{"replies to all public IPv6 are blocked", plain, leaving("2000::/3"), false},
		{"everything outbound is blocked, which spares replies", plain, leaving("0.0.0.0/0"), true},
		{"geo allow mode is turned on",
			fakeFirewallState{cfg: geoCfg, policy: denyAll, rules: ending, env: on2222},
			fakeFirewallState{cfg: geoCfg, policy: denyAll, rules: ending, geoMode: "allow", geo: []string{"ID"}}, false},
		{"a country leaves geo allow mode",
			fakeFirewallState{cfg: geoCfg, policy: denyAll, rules: ending, geoMode: "allow", geo: []string{"ID", "SG"}, env: on2222},
			fakeFirewallState{cfg: geoCfg, policy: denyAll, rules: ending, geoMode: "allow", geo: []string{"ID"}}, false},
		{"a lapsed drop rule is written again",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: dropped(time.Now().Add(-time.Hour)), env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: dropped(later)}, false},
		{"a drop rule lasts longer",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: dropped(soon), env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: dropped(time.Time{})}, false},
		{"a drop rule stays as it is",
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: dropped(soon), env: on2222},
			fakeFirewallState{cfg: conntrack, policy: denyAll, rules: append(dropped(soon), allow(443))}, true},
	} {
		in := FirewallSafetyInput{Config: tc.next.cfg, PortPolicyConfig: tc.next.policy, PortPolicies: tc.next.rules,
			Allowlist: tc.next.allow, Blocklist: tc.next.block, EgressBlocklist: tc.next.egress, SSHPorts: tc.was.env.SSHPorts,
			GeoMode: tc.next.geoMode, GeoAllowed: tc.next.geo, GeoAllowAcknowledged: true}
		_, refusal := ValidateHostFirewall(in, true)
		if refusal == nil {
			t.Fatalf("%s: the strict check passes", tc.name)
		}
		if _, err := judgeRefusedSSH(tc.was, in, true, refusal); (err == nil) != tc.accept {
			t.Errorf("%s: %v, want accept = %v", tc.name, err, tc.accept)
		}
	}
}

// with is f on a host with env.
func (f fakeFirewallState) with(env HostFirewallEnv) fakeFirewallState {
	f.env = env
	return f
}

// admits says whether a new connection from src to port passes state, as the
// packet path decides it: the lists first, then the port rules, then the default.
func admits(s fakeFirewallState, src netip.Addr, port uint16, now time.Time) bool {
	if !s.cfg.Global.Enabled || s.cfg.Global.MonitorOnly {
		return true
	}
	covers := func(entry string) (yes, family bool) {
		prefixes, err := IPListPrefixes(entry)
		if err != nil {
			panic(err)
		}
		for _, p := range prefixes {
			if p.Contains(src) {
				return true, p.Bits() == 0
			}
		}
		return false, false
	}
	wholeFamily := false
	for _, a := range s.allow {
		yes, family := covers(a.IP)
		scoped := len(a.Ports) == 0 || slices.ContainsFunc(a.Ports, func(p PortScope) bool {
			return int(port) >= p.From && int(port) <= max(p.To, p.From)
		})
		if !yes || !scoped || a.ExpiresAt != nil && !a.ExpiresAt.After(now) {
			continue
		}
		if !family {
			return true
		}
		wholeFamily = true
	}
	for _, b := range s.block {
		if yes, family := covers(b.IP); yes && !(family && wholeFamily) {
			return false
		}
	}
	if wholeFamily || s.policy == nil || !s.policy.Enabled {
		return true
	}
	for _, k := range []portPolicyMapKey{{port, "tcp", "ingress"}, {port, "tcp", "both"}, {port, "any", "ingress"}, {port, "any", "both"}} {
		for _, r := range slices.Backward(s.rules) {
			if portPolicyKey(r) != k {
				continue
			}
			if _, _, expired := hostpolicy.PortPolicyDeadline(r, now); !expired {
				return r.Action != "drop"
			}
			break
		}
	}
	return s.policy.DefaultIngress != "deny"
}

// Generated changes that were taken in spite of the guard, where v2.3.0, which
// guarded every port of a process named sshd, refused them: whoever had SSH keeps
// it, except an address that the change itself blocks. No taken change blocks an
// address with a new block wider than an operator's choice.
func TestNoGeneratedChangeTakesSSHAway(t *testing.T) {
	r := rand.New(rand.NewPCG(8, 1))
	pick := func(n int) bool { return r.IntN(n) == 0 }
	now := time.Now()
	soon, later, past := now.Add(10*time.Minute), now.Add(time.Hour), now.Add(-time.Hour)
	configs := []*FullConfigAPI{}
	for range 4 {
		configs = append(configs, &FullConfigAPI{Global: GlobalConfigAPI{Enabled: true, EnableConntrack: true}})
	}
	configs = append(configs, &FullConfigAPI{Global: GlobalConfigAPI{EnableConntrack: true}},
		&FullConfigAPI{Global: GlobalConfigAPI{Enabled: true, MonitorOnly: true, EnableConntrack: true}})
	generate := func(env HostFirewallEnv) fakeFirewallState {
		s := fakeFirewallState{cfg: configs[r.IntN(len(configs))], env: env,
			policy: &PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"}}
		if pick(4) {
			s.policy.DefaultIngress = "allow"
		}
		for _, port := range []uint16{22, 2222, 80, 443, 2222} {
			if !pick(2) {
				continue
			}
			rule := PortPolicyAPI{Port: port, Proto: []string{"tcp", "tcp", "any"}[r.IntN(3)],
				Direction: []string{"ingress", "ingress", "both"}[r.IntN(3)], Action: []string{"allow", "allow", "allow", "drop", "log"}[r.IntN(5)]}
			if pick(4) {
				rule.ExpiresAt = []time.Time{soon, later, past}[r.IntN(3)].Format(time.RFC3339)
			}
			s.rules = append(s.rules, rule)
		}
		if pick(3) {
			e := AllowlistEntry{IP: []string{"203.0.113.5", "203.0.113.0/24", "2001:db8::/64"}[r.IntN(3)]}
			if pick(3) {
				e.Ports = []PortScope{{Proto: "tcp", From: []int{22, 2222}[r.IntN(2)]}}
			}
			if pick(4) {
				e.ExpiresAt = []*time.Time{&soon, &later}[r.IntN(2)]
			}
			s.allow = append(s.allow, e)
		}
		if pick(4) {
			s.block = append(s.block, BlocklistEntry{IP: []string{"0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "198.51.100.0/24",
				"192.0.0.0/3", "2000::/3", "2001::/16", "203.0.0.0/8"}[r.IntN(9)]})
		}
		return s
	}
	clients := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2001:db8::5")}
	// found: what detection answers. listens: where SSH answers in a minute.
	hosts := []struct{ found, named, listens []uint16 }{
		{[]uint16{22}, []uint16{22}, []uint16{22}},
		{[]uint16{2222}, []uint16{2222}, []uint16{2222}},
		{[]uint16{22, 2222}, []uint16{22, 2222}, []uint16{22, 2222}},
		{[]uint16{22}, []uint16{22, 2222}, []uint16{22, 2222}},
		{nil, nil, []uint16{2222}},
	}
	taken := 0
	for n := range 60000 {
		h := hosts[r.IntN(len(hosts))]
		env := HostFirewallEnv{Exemptions: true, SSHPorts: h.found, NamedSSHPorts: h.named}
		was, next := generate(env), generate(env)
		if pick(2) { // a change of one part, as an operator makes it
			changed := next
			next = was
			switch r.IntN(5) {
			case 0:
				next.cfg = changed.cfg
			case 1:
				next.policy = changed.policy
			case 2:
				next.rules = changed.rules
			case 3:
				next.allow = changed.allow
			default:
				next.block = changed.block
			}
		}
		in := FirewallSafetyInput{Config: next.cfg, PortPolicyConfig: next.policy, PortPolicies: next.rules,
			Allowlist: next.allow, Blocklist: next.block, SSHPorts: h.found}
		_, refusal := ValidateHostFirewall(in, true)
		if refusal == nil {
			continue
		}
		if _, err := judgeRefusedSSH(was, in, true, refusal); err != nil {
			continue
		}
		taken++
		old := in
		old.SSHPorts = h.named
		_, oldRefusal := ValidateHostFirewall(old, true)
		for _, client := range clients {
			for _, port := range h.listens {
				if !admits(was, client, port, now) || admits(next, client, port, now) {
					continue
				}
				own := next
				own.cfg, own.policy, own.rules, own.allow = was.cfg, was.policy, was.rules, was.allow
				wide := slices.ContainsFunc(next.block, func(b BlocklistEntry) bool {
					p := netip.MustParsePrefix(b.IP)
					return p.Contains(client) && !slices.Contains(was.block, b) && (p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16)
				})
				if wide || oldRefusal != nil && admits(own, client, port, now) {
					t.Fatalf("change %d takes %s on %d away:\nwas %+v %+v rules %+v allow %+v block %+v\nnext %+v %+v rules %+v allow %+v block %+v", n, client, port,
						was.cfg.Global, was.policy, was.rules, was.allow, was.block, next.cfg.Global, next.policy, next.rules, next.allow, next.block)
				}
			}
		}
	}
	if taken < 100 {
		t.Fatalf("only %d generated changes were taken: the generator misses the case", taken)
	}
	t.Logf("%d changes taken", taken)
}
