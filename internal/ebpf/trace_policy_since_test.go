package ebpf

import (
	"errors"
	"testing"
)

// A Kill policy acts on events from the time it came into force, which a push
// that leaves it acting the same does not move.
func TestKillPolicyActsFromTheTimeItCameIntoForce(t *testing.T) {
	pe := NewPolicyEngine()
	now := uint64(0)
	pe.clock = func() uint64 { return now }
	policy := EnforcementPolicy{ID: 1, Name: "files", Enabled: true, EventTypes: []string{"openat"},
		MatchFilename: "/srv/d/", Action: "kill", KernelEnforce: true}
	alert := EnforcementPolicy{ID: 2, Name: "seen", Enabled: true, EventTypes: []string{"openat"},
		MatchFilename: "/srv/", Action: "alert"}
	load := func(at uint64, p EnforcementPolicy) {
		t.Helper()
		now = at
		if err := pe.ReplacePolicies([]EnforcementPolicy{p, alert}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(at uint64, action uint32) {
		t.Helper()
		got, _ := pe.Evaluate(TraceEvent{EventName: "openat", Filename: "/srv/d/f", MonotonicNs: at})
		if got != action {
			t.Errorf("event at %d: %s, want %s", at, actionName(got), actionName(action))
		}
	}

	load(100, policy)
	want(99, ActionAlert) // the alert policy is as before
	want(100, ActionKill)

	same := policy
	same.Name, same.Description, same.Tags = "renamed", "why", []string{"x"}
	same.EnforcementCoverage = "standard" // what absent means
	load(200, same)
	want(150, ActionKill)

	narrower := policy // a narrowing is a change too
	root := uint32(0)
	narrower.MatchUID = &root
	load(300, narrower)
	want(299, ActionAlert)
	want(300, ActionKill)

	off := narrower
	off.Enabled = false
	load(400, off)
	load(500, narrower)
	want(499, ActionAlert)
	want(500, ActionKill)

	// A set the kernel refuses leaves the times of the set that stays.
	refuse := true
	pe.SetKernelCallbacks(func(uint32, TraceEnforceRuleBPF) error { return nil },
		func(uint32) error {
			if refuse {
				refuse = false
				return errors.New("refused")
			}
			return nil
		})
	now = 600
	if err := pe.ReplacePolicies([]EnforcementPolicy{policy}); err == nil {
		t.Fatal("want the kernel's error")
	}
	want(500, ActionKill)

	now = 700
	added, err := pe.AddPolicy(EnforcementPolicy{Name: "new", Enabled: true, EventTypes: []string{"unlink"}, MatchFilename: "/srv/d/", Action: "kill"})
	if err != nil {
		t.Fatal(err)
	}
	unlinked := func(at uint64) uint32 {
		a, _ := pe.Evaluate(TraceEvent{EventName: "unlink", Filename: "/srv/d/sub/x", MonotonicNs: at})
		return a
	}
	if unlinked(699) != ActionMonitor || unlinked(700) != ActionKill {
		t.Error("an added policy does not count from its time")
	}
	now = 800
	changed := *added
	changed.MatchFilename = "/srv/d/sub/"
	if _, err := pe.UpdatePolicy(added.ID, changed); err != nil {
		t.Fatal(err)
	}
	if unlinked(799) != ActionMonitor || unlinked(800) != ActionKill {
		t.Error("a changed policy does not count from the change")
	}
}
