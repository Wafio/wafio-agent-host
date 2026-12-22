package ebpf

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

// Lapsed and future deadlines are far from any clock the tests run on: the swap reads the real time.
var (
	listNow    = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	listLapsed = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	listLater  = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	listLatest = time.Date(2100, 6, 1, 0, 0, 0, 0, time.UTC)
)

type listEntry struct {
	IP        string      `json:"ip"`
	ExpiresAt *time.Time  `json:"expires_at,omitempty"`
	Ports     []PortScope `json:"ports,omitempty"`
}

func permanent(ip string) listEntry              { return listEntry{IP: ip} }
func until(ip string, at time.Time) listEntry    { return listEntry{IP: ip, ExpiresAt: &at} }
func scoped(ip string, p ...PortScope) listEntry { return listEntry{IP: ip, Ports: p} }
func entries(e ...listEntry) []listEntry         { return append([]listEntry{}, e...) }

func allowEntries(in []listEntry) []AllowlistEntry {
	if in == nil {
		return nil
	}
	out := []AllowlistEntry{}
	for _, e := range in {
		out = append(out, AllowlistEntry{IP: e.IP, ExpiresAt: e.ExpiresAt, Ports: e.Ports})
	}
	return out
}

func blockEntries(in []listEntry) []BlocklistEntry {
	if in == nil {
		return nil
	}
	out := []BlocklistEntry{}
	for _, e := range in {
		out = append(out, BlocklistEntry{IP: e.IP, ExpiresAt: e.ExpiresAt})
	}
	return out
}

func egressEntries(in []listEntry) []EgressBlocklistEntry {
	if in == nil {
		return nil
	}
	out := []EgressBlocklistEntry{}
	for _, e := range in {
		out = append(out, EgressBlocklistEntry{IP: e.IP, ExpiresAt: e.ExpiresAt})
	}
	return out
}

// lists are the three IP lists; a null desired list is left as it is.
type lists struct {
	Allow  []listEntry `json:"allow"`
	Block  []listEntry `json:"block"`
	Egress []listEntry `json:"egress"`
}

type swapInput struct {
	Now     time.Time `json:"now"`
	Live    lists     `json:"live"`
	Desired lists     `json:"desired"`
}

type listWrite struct {
	Key       string      `json:"key"`
	ExpiresAt *time.Time  `json:"expires_at,omitempty"`
	Ports     []PortScope `json:"ports,omitempty"`
}

// listGroup is a run of writes of one kind to one list. Their order inside a group is free.
type listGroup struct {
	Op   string      `json:"op"`   // "put" or "del"
	List string      `json:"list"` // "allow", "block" or "egress"
	Keys []listWrite `json:"keys"`
}

type swapExpected struct {
	Groups []listGroup `json:"groups"`
}

func liveStore(live lists) *fakeListStore {
	f := newFakeListStore()
	for name, list := range map[string][]listEntry{"allow": live.Allow, "block": live.Block, "egress": live.Egress} {
		for _, e := range list {
			var deadline time.Time
			if e.ExpiresAt != nil {
				deadline = *e.ExpiresAt
			}
			f.lists[name][e.IP] = deadline
			if len(e.Ports) > 0 {
				f.ports[e.IP] = e.Ports
			}
		}
	}
	return f
}

func runSwap(name string, in swapInput) golden.Case {
	f := liveStore(in.Live)
	want := swapExpected{Groups: []listGroup{}}
	f.probe = func(op string) {
		field := strings.Fields(op)
		w := listWrite{Key: field[2]}
		if field[0] == "put" {
			if d := f.lists[field[1]][w.Key]; !d.IsZero() {
				d = d.Round(time.Second).UTC()
				w.ExpiresAt = &d
			}
			if field[1] == "allow" {
				w.Ports = f.ports[w.Key]
			}
		}
		if n := len(want.Groups); n == 0 || want.Groups[n-1].Op != field[0] || want.Groups[n-1].List != field[1] {
			want.Groups = append(want.Groups, listGroup{Op: field[0], List: field[1]})
		}
		group := &want.Groups[len(want.Groups)-1]
		group.Keys = append(group.Keys, w)
		slices.SortFunc(group.Keys, func(a, b listWrite) int { return strings.Compare(a.Key, b.Key) })
	}
	update := IPListUpdate{allowEntries(in.Desired.Allow), blockEntries(in.Desired.Block),
		egressEntries(in.Desired.Egress)}
	if err := ReplaceIPLists(f, update, in.Now); err != nil {
		return golden.Case{Name: name, Input: in, Expected: goldenError{err.Error()}}
	}
	return golden.Case{Name: name, Input: in, Expected: want}
}

type swapCase struct {
	name          string
	live, desired lists
}

func TestGoldenIPListSwap(t *testing.T) {
	all := append(diffCases(), mergeCases()...)
	cases := make([]golden.Case, 0, len(all))
	for _, c := range all {
		cases = append(cases, runSwap(c.name, swapInput{listNow, c.live, c.desired}))
	}
	golden.Check(t, "firewall", "ip_lists", cases)
}

func diffCases() []swapCase {
	full := lists{entries(permanent("192.0.2.1")), entries(permanent("198.51.100.1")),
		entries(permanent("203.0.113.1"))}
	ssh := PortScope{Proto: "tcp", From: 22, To: 22}
	return []swapCase{
		{"first push", lists{}, full},
		{"same lists write nothing", full, full},
		{"null lists are left alone", full, lists{}},
		{"empty lists clear", full, lists{entries(), entries(), entries()}},
		{"writes before removals, allowlist removals last",
			lists{entries(permanent("10.0.0.1")), entries(permanent("10.0.0.2")), entries(permanent("10.0.0.3"))},
			lists{entries(permanent("10.1.0.1")), entries(permanent("10.1.0.2")), entries(permanent("10.1.0.3"))}},
		{"a deadline within a second is the same",
			lists{Block: entries(until("10.0.0.1", listLater.Add(400*time.Millisecond)))},
			lists{Block: entries(until("10.0.0.1", listLater))}},
		{"a moved deadline is rewritten",
			lists{Block: entries(until("10.0.0.1", listLater), permanent("10.0.0.2"), until("10.0.0.3", listLater))},
			lists{Block: entries(until("10.0.0.1", listLatest), until("10.0.0.2", listLater), permanent("10.0.0.3"))}},
		{"a lapsed desired entry removes the live one",
			lists{Block: entries(permanent("10.0.0.1"))},
			lists{Block: entries(until("10.0.0.1", listLapsed), until("10.0.0.2", listLapsed))}},
		{"new ports rewrite the entry",
			lists{Allow: entries(scoped("10.0.0.1", ssh))},
			lists{Allow: entries(scoped("10.0.0.1", PortScope{Proto: "tcp", From: 2222, To: 2222}))}},
		{"same ports in another spelling write nothing",
			lists{Allow: entries(scoped("10.0.0.1", ssh))},
			lists{Allow: entries(scoped("10.0.0.1", PortScope{Proto: " TCP ", From: 22}, ssh))}},
		{"dropping the ports rewrites the entry",
			lists{Allow: entries(scoped("10.0.0.1", ssh))},
			lists{Allow: entries(permanent("10.0.0.1"))}},
	}
}

func mergeCases() []swapCase {
	web := PortScope{Proto: "tcp", From: 443}
	ssh := PortScope{Proto: "tcp", From: 22}
	block := func(name string, e ...listEntry) swapCase { return swapCase{name, lists{}, lists{Block: e}} }
	allow := func(name string, e ...listEntry) swapCase { return swapCase{name, lists{}, lists{Allow: e}} }
	return []swapCase{
		block("permanent wins over expiring", until("10.0.0.1", listLater), permanent("10.0.0.1")),
		block("the latest deadline wins", until("10.0.0.1", listLatest), until("10.0.0.1/32", listLater)),
		block("a range becomes prefixes", permanent("192.0.2.1-192.0.2.6")),
		block("mapped and IPv6 entries", permanent("::ffff:192.0.2.1"), permanent("2001:db8::7/64")),
		allow("one prefix with the same ports twice", scoped("10.0.0.0/24", web), scoped("10.0.0.9/24", web)),
		allow("one prefix with different ports", scoped("10.0.0.0/24", web), scoped("10.0.0.9/24", ssh)),
		allow("ports on every address", scoped("0.0.0.0/0", ssh)),
		allow("unknown protocol", scoped("10.0.0.1", PortScope{Proto: "icmp", From: 1})),
		{"one bad entry writes nothing", lists{},
			lists{Allow: entries(permanent("10.0.0.1")), Block: entries(permanent("bad"))}},
		{"egress addresses and prefixes", lists{Egress: entries(permanent("10.9.0.0/16"))},
			lists{Egress: entries(permanent("0.0.0.0/0"), permanent("203.0.113.5"), permanent("198.51.100.0/24"),
				permanent("2001:db8::/32"))}},
	}
}

type capacityInput struct {
	Now      time.Time             `json:"now"`
	Allow    bool                  `json:"allow"` // the allowlist never sheds live stale keys first
	Capacity int                   `json:"capacity"`
	Live     map[string]*time.Time `json:"live"` // key -> deadline, null: permanent
	Desired  map[string]*time.Time `json:"desired"`
}

type capacityExpected struct {
	StaleFirst  bool `json:"stale_first"`
	LapsedFirst bool `json:"lapsed_first"`
}

func TestGoldenIPListCapacity(t *testing.T) {
	keys := func(deadline *time.Time, k ...string) map[string]*time.Time {
		out := map[string]*time.Time{}
		for _, key := range k {
			out[key] = deadline
		}
		return out
	}
	one, two := keys(nil, "10.0.0.1"), keys(nil, "10.0.0.1", "10.0.0.2")
	other := keys(nil, "10.0.1.1", "10.0.1.2")
	lapsed := keys(&listLapsed, "10.0.0.1", "10.0.0.2")
	inputs := []struct {
		name          string
		allow         bool
		capacity      int
		live, desired map[string]*time.Time
	}{
		{"fits beside the stale keys", false, 4, two, other},
		{"block list sheds stale keys first", false, 3, two, other},
		{"block list too small even then", false, 1, one, other},
		{"allowlist sheds lapsed keys first", true, 3, lapsed, other},
		{"allowlist refuses to shed live stale keys", true, 3, two, other},
		{"a full map with the same keys", true, 2, two, two},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		times := func(in map[string]*time.Time) map[string]time.Time {
			out := map[string]time.Time{}
			for k, d := range in {
				out[k] = time.Time{}
				if d != nil {
					out[k] = *d
				}
			}
			return out
		}
		name := "blocklist (IPv4)"
		if c.allow {
			name = "allowlist (IPv4)"
		}
		side := &ipListSide{name: name, capacity: c.capacity, allow: c.allow, live: times(c.live),
			desired: times(c.desired)}
		in := capacityInput{listNow, c.allow, c.capacity, c.live, c.desired}
		var want any
		if err := planListCapacity([]*ipListSide{side}, listNow); err != nil {
			want = goldenError{err.Error()}
		} else {
			want = capacityExpected{side.staleFirst, side.lapsedFirst}
		}
		cases = append(cases, golden.Case{Name: c.name, Input: in, Expected: want})
	}
	golden.Check(t, "firewall", "list_capacity", cases)
}
