package ebpf

import (
	"slices"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type loadInput struct {
	Policies []EnforcementPolicy `json:"policies"`
	Kernel   bool                `json:"kernel"` // a kernel rule table is wired
}

// loadedPolicy holds the fields of a stored policy that loading decides.
type loadedPolicy struct {
	ID                     uint32 `json:"id"`
	Action                 string `json:"action"`
	MatchCommMode          string `json:"match_comm_mode"`
	KernelEnforce          bool   `json:"kernel_enforce"`
	KernelEnforceRequested bool   `json:"kernel_enforce_requested"`
	AutoDowngraded         bool   `json:"auto_downgraded"`
	EnforcementMode        string `json:"enforcement_mode"`
}

type kernelRule struct {
	EventType   uint32 `json:"event_type"`
	Action      uint32 `json:"action"`
	MinSeverity uint32 `json:"min_severity"`
	PolicyID    uint32 `json:"policy_id"`
}

type loadExpected struct {
	Policies    []loadedPolicy `json:"policies"`
	KernelRules []kernelRule   `json:"kernel_rules"`
}

func runLoad(name string, in loadInput) golden.Case {
	pe := NewPolicyEngine()
	rules := map[uint32]TraceEnforceRuleBPF{}
	if in.Kernel {
		pe.SetKernelCallbacks(
			func(et uint32, r TraceEnforceRuleBPF) error { rules[et] = r; return nil },
			func(et uint32) error { delete(rules, et); return nil })
	}
	if err := pe.ReplacePolicies(in.Policies); err != nil {
		return golden.Case{Name: name, Input: in, Expected: goldenError{err.Error()}}
	}
	want := loadExpected{Policies: []loadedPolicy{}, KernelRules: []kernelRule{}}
	for _, p := range pe.ListPolicies() {
		want.Policies = append(want.Policies, loadedPolicy{p.ID, p.Action, p.MatchCommMode, p.KernelEnforce,
			p.KernelEnforceRequested, p.AutoDowngraded, p.EnforcementMode})
	}
	slices.SortFunc(want.Policies, func(a, b loadedPolicy) int { return int(a.ID) - int(b.ID) })
	for et := uint32(1); et <= TraceEventMax; et++ {
		if r, ok := rules[et]; ok {
			want.KernelRules = append(want.KernelRules, kernelRule{et, r.Action, r.MinSeverity, r.PolicyID})
		}
	}
	return golden.Case{Name: name, Input: in, Expected: want}
}

func TestGoldenPolicyLoad(t *testing.T) {
	cases := []golden.Case{}
	for _, c := range append(loadCases(), refusedCases()...) {
		cases = append(cases, runLoad(c.name, c.in))
	}
	golden.Check(t, "enforce", "policy_load", cases)
}

type loadCase struct {
	name string
	in   loadInput
}

// inKernel is a policy that asks for kernel enforcement.
func inKernel(id uint32, action, minSeverity string, events ...string) EnforcementPolicy {
	return enabled(id, action, EnforcementPolicy{KernelEnforce: true, MinSeverity: minSeverity, EventTypes: events})
}

func loadCases() []loadCase {
	kernel := func(name string, p ...EnforcementPolicy) loadCase { return loadCase{name, loadInput{p, true}} }
	narrow := inKernel(1, "kill", "", "execve")
	narrow.MatchComm = "xmrig"
	dry := inKernel(1, "simulate", "", "execve")
	off := inKernel(1, "alert", "", "execve")
	off.Enabled = false
	return []loadCase{
		kernel("no policies"),
		kernel("kernel rule for each named event", inKernel(1, "kill", "critical", "finit_module", "INIT_MODULE")),
		{"without a rule table everything runs in userspace",
			loadInput{[]EnforcementPolicy{inKernel(1, "alert", "", "execve")}, false}},
		kernel("block is stored as alert", inKernel(1, "block", "", "connect")),
		kernel("simulate never goes to the kernel", dry),
		kernel("a process criterion keeps the policy in userspace", narrow),
		kernel("two severity thresholds on one event", inKernel(1, "alert", "low", "bpf"),
			inKernel(2, "kill", "high", "bpf", "ptrace")),
		kernel("the stronger action takes the slot", inKernel(1, "alert", "", "ptrace"),
			inKernel(2, "kill", "", "ptrace")),
		kernel("equal actions: the lowest id takes the slot", inKernel(8, "alert", "", "mount"),
			inKernel(3, "alert", "", "mount")),
		kernel("no event list covers every event", inKernel(1, "alert", "high")),
		kernel("disabled policy has no rule", off),
		kernel("userspace policy has no rule", enabled(1, "alert", EnforcementPolicy{})),
		kernel("an empty comm mode loads as substring", enabled(1, "alert", EnforcementPolicy{MatchComm: "nc"})),
		kernel("a given comm mode is kept",
			enabled(1, "alert", EnforcementPolicy{MatchComm: "nc", MatchCommMode: "word"})),
	}
}

func refusedCases() []loadCase {
	refused := func(name string, p ...EnforcementPolicy) loadCase { return loadCase{name, loadInput{p, false}} }
	alert := func(p EnforcementPolicy) EnforcementPolicy { return enabled(1, "alert", p) }
	broad := func(p EnforcementPolicy) EnforcementPolicy {
		p = enabled(1, "kill", p)
		p.KillAcknowledged = false
		return p
	}
	unnamed := alert(EnforcementPolicy{})
	unnamed.Name = "  "
	return []loadCase{
		refused("no name", unnamed),
		refused("id zero", enabled(0, "alert", EnforcementPolicy{})),
		refused("highest id is reserved", enabled(^uint32(0), "alert", EnforcementPolicy{})),
		refused("duplicate id", alert(EnforcementPolicy{}), alert(EnforcementPolicy{})),
		refused("unknown action", enabled(1, "deny", EnforcementPolicy{})),
		refused("unknown severity", alert(EnforcementPolicy{MinSeverity: "urgent"})),
		refused("unknown event type", alert(EnforcementPolicy{EventTypes: []string{"open"}})),
		refused("IPv6 destination", alert(EnforcementPolicy{MatchDestIP: "2001:db8::9"})),
		refused("port zero", alert(EnforcementPolicy{MatchDestPort: "80,0"})),
		refused("unknown comm mode", alert(EnforcementPolicy{MatchCommMode: "prefix"})),
		refused("kill that narrows nothing", broad(EnforcementPolicy{EventTypes: []string{"execve"}})),
		refused("kill narrowed only by broad terms",
			broad(EnforcementPolicy{MatchFilename: "/usr/", MatchComm: "sh", MatchUID: uidPtr(0)})),
		refused("kill narrowed by one term", broad(EnforcementPolicy{MatchFilename: "/usr/bin/nmap"})),
		refused("one refused policy refuses the set",
			alert(EnforcementPolicy{}), enabled(2, "deny", EnforcementPolicy{})),
	}
}
