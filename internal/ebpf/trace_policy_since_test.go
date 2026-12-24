package ebpf

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

// killPolicy kills for an open below /srv/d/.
func killPolicy() EnforcementPolicy {
	return EnforcementPolicy{ID: 1, Name: "files", Enabled: true, EventTypes: []string{"openat", "chmod"},
		MatchFilename: "/srv/d/", Action: "kill", KernelEnforce: true}
}

// sinceEngine is a policy engine with a clock the test sets. load applies a set
// at a time; judge gives what the engine does for an open of path by uid at a
// time, and the reason its log entry names.
func sinceEngine(t *testing.T) (pe *PolicyEngine, load func(uint64, ...EnforcementPolicy), judge func(uint64, string, uint32) (uint32, string)) {
	t.Helper()
	pe = NewPolicyEngine()
	now := uint64(0)
	pe.clock = func() uint64 { return now }
	load = func(at uint64, set ...EnforcementPolicy) {
		t.Helper()
		now = at
		if err := pe.ReplacePolicies(set); err != nil {
			t.Fatal(err)
		}
	}
	judge = func(at uint64, path string, uid uint32) (uint32, string) {
		action, _ := pe.Evaluate(TraceEvent{EventName: "openat", Filename: path, UID: uid, MonotonicNs: at})
		reason := ""
		for _, e := range pe.DrainEnforcementLog(10) {
			reason = e.FailureReason
		}
		return action, reason
	}
	return pe, load, judge
}

// An event is killed for when the policies in force now kill for it and those in
// force when it happened did too.
func TestKillNeedsAPolicyThenAndNow(t *testing.T) {
	set := func(edit func(p *EnforcementPolicy)) []EnforcementPolicy {
		p := killPolicy()
		if edit != nil {
			edit(&p)
		}
		return []EnforcementPolicy{p}
	}
	other := func(p *EnforcementPolicy) { p.ID, p.MatchFilename = 2, "/srv/d/f" }
	const killed, spared, quiet = ActionKill, ActionAlert, ActionMonitor
	for _, c := range []struct {
		name          string
		before, after []EnforcementPolicy
		path          string
		want          uint32
	}{
		{"path added", set(nil), set(func(p *EnforcementPolicy) { p.MatchFilename += ",/srv/e/" }), "/srv/d/f", killed},
		{"event type added", set(nil), set(func(p *EnforcementPolicy) { p.EventTypes = append(slices.Clone(p.EventTypes), "unlink") }), "/srv/d/f", killed},
		{"full coverage", set(nil), set(func(p *EnforcementPolicy) { p.EnforcementCoverage = "full" }), "/srv/d/f", killed},
		{"types reordered", set(nil), set(func(p *EnforcementPolicy) { p.EventTypes = []string{"chmod", "openat"} }), "/srv/d/f", killed},
		{"new ID", set(nil), set(func(p *EnforcementPolicy) { p.ID = 9 }), "/srv/d/f", killed},
		{"narrowed", set(nil), set(func(p *EnforcementPolicy) { p.MatchUID = new(uint32) }), "/srv/d/f", killed},
		{"another policy covers it now", set(nil), set(other), "/srv/d/f", killed},
		{"was alert", set(func(p *EnforcementPolicy) { p.Action = "alert" }), set(nil), "/srv/d/f", spared},
		{"was disabled", set(func(p *EnforcementPolicy) { p.Enabled = false }), set(nil), "/srv/d/f", spared},
		{"new policy", nil, set(nil), "/srv/d/f", spared},
		{"path added, the event on it", set(nil), set(func(p *EnforcementPolicy) { p.MatchFilename += ",/srv/e/" }), "/srv/e/f", spared},
		{"deleted", set(nil), nil, "/srv/d/f", quiet},
		{"disabled", set(nil), set(func(p *EnforcementPolicy) { p.Enabled = false }), "/srv/d/f", quiet},
	} {
		_, load, judge := sinceEngine(t)
		load(100, c.before...)
		load(5000, c.after...)
		got, reason := judge(4999, c.path, 0)
		if got != c.want || (reason != "") != (c.want == spared) {
			t.Errorf("%s: %s (%q), want %s", c.name, actionName(got), reason, actionName(c.want))
		}
	}
}

func TestKillVersionsOverSeveralSets(t *testing.T) {
	pe, load, judge := sinceEngine(t)
	want := func(at uint64, path string, action uint32) {
		t.Helper()
		if got, _ := judge(at, path, 0); got != action {
			t.Errorf("event at %d on %s: %s, want %s", at, path, actionName(got), actionName(action))
		}
	}
	first, second := killPolicy(), killPolicy()
	second.MatchFilename = "/srv/e/"

	load(100, first)
	want(99, "/srv/d/f", ActionAlert) // before the first set: recorded only
	want(100, "/srv/d/f", ActionKill)
	load(200, second)
	load(300, first) // as a rollback does
	want(150, "/srv/d/f", ActionKill)
	want(250, "/srv/d/f", ActionAlert) // the set of its time did not cover it
	want(250, "/srv/e/f", ActionMonitor)
	load(400)
	load(500, first)
	want(350, "/srv/d/f", ActionKill)
	want(450, "/srv/d/f", ActionAlert) // deleted then

	// A repeated push adds no version, whatever its names and order.
	gone := len(pe.past)
	for i := range 5 {
		same := first
		same.Name, same.Description, same.Tags = fmt.Sprint("n", i), "why", []string{"x"}
		load(600+uint64(i), same)
	}
	if len(pe.past) != gone {
		t.Errorf("repeated pushes added %d versions", len(pe.past)-gone)
	}
	want(550, "/srv/d/f", ActionKill)

	// A set the kernel refuses changes no time.
	refuse := true
	pe.SetKernelCallbacks(func(uint32, TraceEnforceRuleBPF) error { return nil },
		func(uint32) error {
			if refuse {
				refuse = false
				return errors.New("refused")
			}
			return nil
		})
	if err := pe.ReplacePolicies([]EnforcementPolicy{second}); err == nil {
		t.Fatal("want the kernel's error")
	}
	want(550, "/srv/d/f", ActionKill)
	if len(pe.past) != gone {
		t.Errorf("a refused set added %d versions", len(pe.past)-gone)
	}
}

// The versions kept are bounded in number and age; an event older than them is
// recorded only.
func TestKillVersionsAreBounded(t *testing.T) {
	pe, load, judge := sinceEngine(t)
	version := func(i int) EnforcementPolicy {
		p := killPolicy()
		p.MatchFilename = fmt.Sprintf("/srv/d/,/srv/%d/", i)
		return p
	}
	const n = pastVersionsKept + 10
	for i := range n {
		load(uint64(100*(i+1)), version(i))
	}
	if len(pe.past) != pastVersionsKept {
		t.Fatalf("%d versions kept, want %d", len(pe.past), pastVersionsKept)
	}
	if got, reason := judge(150, "/srv/d/f", 0); got != ActionAlert || reason == "" {
		t.Errorf("older than the versions kept: %s (%q)", actionName(got), reason)
	}
	if got, _ := judge(2050, "/srv/d/f", 0); got != ActionKill {
		t.Errorf("within the versions kept: %s", actionName(got))
	}
	load(100*n+pastVersionsAge+1, version(0))
	if len(pe.past) != 1 {
		t.Errorf("%d versions kept past their age, want the last one", len(pe.past))
	}
}

func TestKillVersionsFollowSinglePolicyChanges(t *testing.T) {
	pe := NewPolicyEngine()
	now := uint64(100)
	pe.clock = func() uint64 { return now }
	added, err := pe.AddPolicy(killPolicy())
	if err != nil {
		t.Fatal(err)
	}
	judge := func(at uint64) uint32 {
		a, _ := pe.Evaluate(TraceEvent{EventName: "openat", Filename: "/srv/d/f", MonotonicNs: at})
		return a
	}
	now = 200
	changed := *added
	changed.MatchFilename = "/srv/d/,/srv/e/"
	if _, err := pe.UpdatePolicy(added.ID, changed); err != nil {
		t.Fatal(err)
	}
	if judge(99) != ActionAlert || judge(150) != ActionKill {
		t.Error("an added then changed policy does not count from when it came")
	}
	now = 300
	if err := pe.DeletePolicy(added.ID); err != nil {
		t.Fatal(err)
	}
	if judge(150) != ActionMonitor || len(pe.inForce) != 0 || len(pe.past) != 2 {
		t.Errorf("a deleted policy: %d in force, %d gone", len(pe.inForce), len(pe.past))
	}
}

// Events read late come in bulk: the log gets one entry for a process and policy.
func TestSparedKillIsLoggedOnceForAProcess(t *testing.T) {
	pe, load, _ := sinceEngine(t)
	load(100)
	load(5000, killPolicy())
	for range 50 {
		for pid := range uint32(2) {
			got, _ := pe.Evaluate(TraceEvent{EventName: "openat", Filename: "/srv/d/f", PID: pid + 1, MonotonicNs: 4999})
			if got != ActionAlert {
				t.Fatalf("got %s, want alert", actionName(got))
			}
		}
	}
	if n := len(pe.DrainEnforcementLog(1000)); n != 2 {
		t.Errorf("%d log entries for 2 processes", n)
	}
}

// The versions of then are read once for an event, not once for each policy
// that matches it now.
func TestKillVersionsAreReadOnceForAnEvent(t *testing.T) {
	const policies = 200
	set := func(dir string) (all []EnforcementPolicy) {
		for i := range policies {
			p := killPolicy()
			p.ID, p.MatchFilename = uint32(i+1), dir
			all = append(all, p)
		}
		return all
	}
	pe, load, _ := sinceEngine(t)
	load(100, set("/srv/old/")...)
	load(5000, set("/srv/new/")...)
	// Matching a path with a capital allocates, so allocations count matches.
	allocs := testing.AllocsPerRun(10, func() {
		pe.Evaluate(TraceEvent{EventName: "openat", Filename: "/srv/New/x", MonotonicNs: 4999})
	})
	if allocs > 10*policies {
		t.Errorf("%.0f allocations for one event and %d policies", allocs, policies)
	}
}
