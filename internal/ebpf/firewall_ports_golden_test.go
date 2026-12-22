//go:build linux

package ebpf

import (
	"testing"
	"time"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type portKey struct {
	Port      uint16 `json:"port"`
	Proto     uint8  `json:"proto"`
	Direction uint8  `json:"direction"`
}

type portRuleExpected struct {
	Key       portKey    `json:"key"`
	Action    uint32     `json:"action"`     // kernel action number
	ExpiresAt *time.Time `json:"expires_at"` // null: permanent
	Expired   bool       `json:"expired"`    // the slot is emptied instead of written
}

type portRuleInput struct {
	Now  time.Time     `json:"now"`
	Rule PortPolicyAPI `json:"rule"`
}

func keyOf(r PortPolicyAPI) portKey {
	return portKey{r.Port, protoStringToNum(r.Proto), directionStringToNum(r.Direction)}
}

// portActionNumber is the kernel action that reads back as name.
func portActionNumber(t *testing.T, name string) uint32 {
	t.Helper()
	for v := range uint32(3) {
		if portActionName(v) == name {
			return v
		}
	}
	t.Fatalf("no kernel action for %q", name)
	return 0
}

func rule(port uint16, proto, direction, action string) PortPolicyAPI {
	return PortPolicyAPI{Port: port, Proto: proto, Direction: direction, Action: action}
}

func TestGoldenPortRules(t *testing.T) {
	ttl := func(ms int64, at string) PortPolicyAPI {
		r := rule(22, "tcp", "ingress", "allow")
		r.TTLMs, r.ExpiresAt = ms, at
		return r
	}
	inputs := []struct {
		name string
		rule PortPolicyAPI
	}{
		{"allow TCP in", rule(22, "tcp", "ingress", "allow")},
		{"drop UDP out", rule(53, "udp", "egress", "drop")},
		{"log any protocol both ways", rule(65535, "any", "both", "log")},
		{"protocol and direction left out", rule(80, "", "", "drop")},
		{"lifetime", ttl(60000, "")},
		{"expiry time", ttl(0, "2026-01-02T00:00:00Z")},
		{"expiry with an offset", ttl(0, "2026-01-01T09:00:00+07:00")},
		{"the earlier of lifetime and expiry", ttl(60000, "2026-01-02T00:00:00Z")},
		{"expiry before the lifetime ends", ttl(172800000, "2026-01-02T00:00:00Z")},
		{"expired", ttl(0, "2000-01-01T00:00:00Z")},
		{"expiring now is expired", ttl(0, "2026-01-01T00:00:00Z")},
		{"port zero", rule(0, "tcp", "ingress", "allow")},
		{"unknown action", rule(22, "tcp", "ingress", "reject")},
		{"long unknown action is clipped", rule(22, "tcp", "ingress", "allow-everything-now")},
		{"protocol in upper case", rule(22, "TCP", "ingress", "allow")},
		{"unknown protocol", rule(22, "icmp", "ingress", "allow")},
		{"unknown direction", rule(22, "tcp", "in", "allow")},
		{"negative lifetime", ttl(-1, "")},
		{"expiry that is not a time", ttl(0, "tomorrow")},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		var want any
		if err := ValidatePortPolicyRule(c.rule); err != nil {
			want = goldenError{err.Error()}
		} else {
			ok := portRuleExpected{Key: keyOf(c.rule), Action: portActionNumber(t, c.rule.Action)}
			deadline, expiring, expired := PortPolicyDeadline(c.rule, listNow)
			if expiring {
				deadline = deadline.UTC()
				ok.ExpiresAt = &deadline
			}
			ok.Expired = expired
			want = ok
		}
		cases = append(cases, golden.Case{Name: c.name, Input: portRuleInput{listNow, c.rule}, Expected: want})
	}
	golden.Check(t, "firewall", "port_rules", cases)
}

type portWrite struct {
	Op   string        `json:"op"` // "add" or "remove"
	Rule PortPolicyAPI `json:"rule"`
}

// portTable lists its rules in the order given and records every write.
type portTable struct {
	live   []PortPolicyAPI
	writes []portWrite
}

func (p *portTable) ListPortPolicies(int) ([]PortPolicyAPI, error) { return p.live, nil }

func (p *portTable) AddPortPolicy(r PortPolicyAPI) error {
	p.writes = append(p.writes, portWrite{"add", r})
	return nil
}

func (p *portTable) RemovePortPolicy(port uint16, proto, direction string) error {
	p.writes = append(p.writes, portWrite{"remove", PortPolicyAPI{Port: port, Proto: proto, Direction: direction}})
	return nil
}

type portSwapInput struct {
	Live    []PortPolicyAPI `json:"live"`
	Desired []PortPolicyAPI `json:"desired"`
}

type portSwapExpected struct {
	Writes []portWrite `json:"writes"`
}

func TestGoldenPortSwap(t *testing.T) {
	rules := func(r ...PortPolicyAPI) []PortPolicyAPI { return append([]PortPolicyAPI{}, r...) }
	tcp := func(port uint16, action string) PortPolicyAPI { return rule(port, "tcp", "ingress", action) }
	ssh, web, db := tcp(22, "allow"), tcp(80, "allow"), tcp(5432, "drop")
	inputs := []struct {
		name          string
		live, desired []PortPolicyAPI
	}{
		{"first push writes allow rules first", rules(), rules(db, ssh, web)},
		{"same set is written in place", rules(ssh, db), rules(ssh, db)},
		{"stale deny rules go before stale allow rules", rules(web, db, ssh), rules(ssh, tcp(443, "allow"))},
		{"a changed action is one write", rules(web), rules(tcp(80, "drop"))},
		{"a key that changes is added before the old one goes", rules(web), rules(rule(80, "any", "both", "allow"))},
		{"the last rule of one key wins", rules(), rules(web, tcp(80, "log"))},
		{"protocol left out is any", rules(rule(80, "any", "ingress", "allow")), rules(rule(80, "", "", "drop"))},
		{"empty set removes everything", rules(ssh, db), rules()},
		{"one bad rule writes nothing", rules(ssh), rules(web, tcp(0, "allow"))},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		table := &portTable{live: c.live, writes: []portWrite{}}
		var want any
		if err := replacePortPolicies(table, c.desired); err != nil {
			want = goldenError{err.Error()}
		} else {
			want = portSwapExpected{table.writes}
		}
		cases = append(cases, golden.Case{Name: c.name, Input: portSwapInput{c.live, c.desired}, Expected: want})
	}
	golden.Check(t, "firewall", "port_swap", cases)
}

type scopeBytes struct {
	Lo    uint16 `json:"lo"`
	Hi    uint16 `json:"hi"`
	Proto uint8  `json:"proto"`
}

type scopesExpected struct {
	Normalized []PortScope  `json:"normalized"`
	Key        string       `json:"key"`
	Flags      uint32       `json:"flags"`
	Scopes     []scopeBytes `json:"scopes"` // the used part of struct allow_val
}

func TestGoldenAllowScopes(t *testing.T) {
	p := func(proto string, from, to int) PortScope { return PortScope{Proto: proto, From: from, To: to} }
	disjoint := func(n int) []PortScope {
		out := []PortScope{}
		for i := range n {
			out = append(out, p("tcp", 100+i*10, 0))
		}
		return out
	}
	inputs := []struct {
		name  string
		ports []PortScope
	}{
		{"no ports allows everything", []PortScope{}},
		{"one port", []PortScope{p("tcp", 22, 0)}},
		{"adjacent ranges merge", []PortScope{p("tcp", 81, 90), p("tcp", 80, 80)}},
		{"overlapping ranges merge", []PortScope{p("udp", 10, 30), p("udp", 20, 25), p("udp", 29, 40)}},
		{"protocols stay apart", []PortScope{p("udp", 53, 0), p("tcp", 53, 0)}},
		{"any swallows ranges inside it", []PortScope{p("tcp", 80, 85), p("any", 70, 90), p("udp", 90, 0)}},
		{"a wider range than any stays", []PortScope{p("tcp", 60, 100), p("any", 70, 90)}},
		{"sorted by port then protocol", []PortScope{p("udp", 9000, 0), p(" Any ", 443, 0), p("TCP", 22, 0)}},
		{"highest port", []PortScope{p("any", 1, 65535)}},
		{"as many ranges as an entry holds", disjoint(allowMaxScopes)},
		{"one range too many", disjoint(allowMaxScopes + 1)},
		{"unknown protocol", []PortScope{p("sctp", 22, 0)}},
		{"port zero", []PortScope{p("tcp", 0, 0)}},
		{"port too high", []PortScope{p("tcp", 1, 65536)}},
		{"range ending before it starts", []PortScope{p("tcp", 90, 80)}},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		var v AllowVal
		var want any
		if err := allowValScopes(&v, c.ports); err != nil {
			want = goldenError{err.Error()}
		} else {
			norm, err := NormalizePortScopes(c.ports)
			if err != nil {
				t.Fatal(err)
			}
			ok := scopesExpected{append([]PortScope{}, norm...), PortScopesKey(norm), v.Flags, []scopeBytes{}}
			for _, s := range v.Scopes[:v.NScopes] {
				ok.Scopes = append(ok.Scopes, scopeBytes{s.Lo, s.Hi, s.Proto})
			}
			want = ok
		}
		cases = append(cases, golden.Case{Name: c.name, Input: c.ports, Expected: want})
	}
	golden.Check(t, "firewall", "allow_scopes", cases)
}
