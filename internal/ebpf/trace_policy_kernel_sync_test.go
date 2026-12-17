package ebpf

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func kernelSyncEngine() (*PolicyEngine, map[uint32]TraceEnforceRuleBPF) {
	pe := NewPolicyEngine()
	rules := map[uint32]TraceEnforceRuleBPF{}
	pe.SetKernelCallbacks(
		func(et uint32, r TraceEnforceRuleBPF) error { rules[et] = r; return nil },
		func(et uint32) error { delete(rules, et); return nil },
	)
	return pe, rules
}

// Without the kernel callbacks no policy can run in the kernel: it is marked
// downgraded and the kill routes are still refreshed.
func TestKernelSyncWithoutCallbacksDowngrades(t *testing.T) {
	pe := NewPolicyEngine()
	routed := 0
	pe.killRouting = func(killRoutes) { routed++ }
	p := addPolicy(t, pe, EnforcementPolicy{Name: "k", Enabled: true, Action: "alert", KernelEnforce: true, EventTypes: []string{"execve"}})
	if p.KernelEnforce || !p.AutoDowngraded || p.EnforcementMode != "downgraded" || routed != 1 {
		t.Fatalf("policy %+v routed=%d", p, routed)
	}
}

// One slot per event type: the strongest action, then the lowest policy ID.
func TestKernelSyncPicksOneRulePerEventType(t *testing.T) {
	pe, rules := kernelSyncEngine()
	addPolicy(t, pe, EnforcementPolicy{Name: "alert", Enabled: true, Action: "alert", KernelEnforce: true, EventTypes: []string{"execve"}})
	killBoth := addPolicy(t, pe, EnforcementPolicy{Name: "kill both", Enabled: true, Action: "kill", KernelEnforce: true, KillAcknowledged: true, EventTypes: []string{"execve", "Connect"}})
	addPolicy(t, pe, EnforcementPolicy{Name: "kill exec", Enabled: true, Action: "kill", KernelEnforce: true, KillAcknowledged: true, EventTypes: []string{"EXECVE"}})
	want := TraceEnforceRuleBPF{Enabled: 1, Action: ActionKill, MinSeverity: ParseSeverityName(""), PolicyID: killBoth.ID}
	if len(rules) != 2 || rules[TraceExecve] != want || rules[TraceConnect] != want {
		t.Fatalf("rules %+v, want execve and connect to hold %+v", rules, want)
	}
}

func TestKernelSyncWithoutEventTypesCoversEveryType(t *testing.T) {
	pe, rules := kernelSyncEngine()
	p := addPolicy(t, pe, EnforcementPolicy{Name: "all", Enabled: true, Action: "alert", KernelEnforce: true, MinSeverity: "high"})
	if len(rules) != int(TraceEventMax) {
		t.Fatalf("%d rules, want one per event type (%d)", len(rules), TraceEventMax)
	}
	for et := uint32(1); et <= TraceEventMax; et++ {
		if r := rules[et]; r.PolicyID != p.ID || r.Action != ActionAlert || r.MinSeverity != SevHigh {
			t.Fatalf("event type %d: %+v", et, r)
		}
	}
}

func TestKernelSyncSkipsPoliciesTheKernelCannotRun(t *testing.T) {
	pe, rules := kernelSyncEngine()
	addPolicy(t, pe, EnforcementPolicy{Name: "off", Enabled: false, Action: "alert", KernelEnforce: true, EventTypes: []string{"execve"}})
	byComm := addPolicy(t, pe, EnforcementPolicy{Name: "comm", Enabled: true, Action: "alert", KernelEnforce: true, EventTypes: []string{"execve"}, MatchComm: "nc"})
	userspace := addPolicy(t, pe, EnforcementPolicy{Name: "userspace", Enabled: true, Action: "alert", EventTypes: []string{"execve"}})
	if len(rules) != 0 {
		t.Fatalf("rules %+v", rules)
	}
	if byComm.KernelEnforce || !byComm.AutoDowngraded || userspace.EnforcementMode != "userspace" {
		t.Fatalf("comm policy %+v, userspace policy %+v", byComm, userspace)
	}
}

// A policy that shares an event type with a different threshold goes to
// userspace whole, also for the event types it holds alone.
func TestKernelSyncDowngradesPoliciesWithDifferentThresholds(t *testing.T) {
	pe, rules := kernelSyncEngine()
	low := addPolicy(t, pe, EnforcementPolicy{Name: "low", Enabled: true, Action: "alert", KernelEnforce: true, MinSeverity: "low", EventTypes: []string{"execve"}})
	if len(rules) != 1 {
		t.Fatalf("a lone policy: %+v", rules)
	}
	high := addPolicy(t, pe, EnforcementPolicy{Name: "high", Enabled: true, Action: "alert", KernelEnforce: true, MinSeverity: "high", EventTypes: []string{"execve", "connect"}})
	if len(rules) != 0 {
		t.Fatalf("rules after the conflict: %+v", rules)
	}
	for _, id := range []uint32{low.ID, high.ID} {
		if p, err := pe.GetPolicy(id); err != nil || p.KernelEnforce || p.EnforcementMode != "downgraded" {
			t.Fatalf("policy %d: %+v %v", id, p, err)
		}
	}
}

func TestKernelSyncReportsMapErrors(t *testing.T) {
	boom := errors.New("boom")
	pe := NewPolicyEngine()
	pe.SetKernelCallbacks(
		func(uint32, TraceEnforceRuleBPF) error { return nil },
		func(et uint32) error {
			if et == TraceConnect {
				return boom
			}
			return nil
		},
	)
	_, err := pe.AddPolicy(EnforcementPolicy{Name: "x", Enabled: true, Action: "alert", KernelEnforce: true, EventTypes: []string{"execve"}})
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), fmt.Sprintf("remove kernel policy %d: boom", TraceConnect)) {
		t.Fatalf("a failed removal: %v", err)
	}

	pe = NewPolicyEngine()
	pe.SetKernelCallbacks(
		func(uint32, TraceEnforceRuleBPF) error { return boom },
		func(uint32) error { return nil },
	)
	_, err = pe.AddPolicy(EnforcementPolicy{Name: "x", Enabled: true, Action: "alert", KernelEnforce: true, EventTypes: []string{"execve"}})
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), fmt.Sprintf("push kernel policy %d: boom", TraceExecve)) {
		t.Fatalf("a failed push: %v", err)
	}
	if _, err := pe.GetPolicy(1); err == nil {
		t.Fatal("a policy whose rule could not be pushed was kept")
	}
}
