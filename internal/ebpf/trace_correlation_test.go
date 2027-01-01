package ebpf

import (
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

func cond(field, op string, value any) tracefilter.CorrelationCondition {
	return tracefilter.CorrelationCondition{Field: field, Op: op, Value: value}
}

func corrChain(entity string, last ...tracefilter.CorrelationCondition) *tracefilter.CorrelationRule {
	return &tracefilter.CorrelationRule{
		ID: "c", Name: "Chain", Entity: entity, MaxSpan: 5 * time.Minute, Action: tracefilter.CorrelationActionKill,
		Stages: []tracefilter.CorrelationStage{
			{Conditions: []tracefilter.CorrelationCondition{cond("event_name", "eq", "openat")}},
			{Within: time.Minute, Conditions: last},
		},
	}
}

func corrEvent(name string, at time.Time) *TraceEvent {
	return &TraceEvent{EventName: name, Comm: "sh", ParentComm: "php-fpm", PID: 4242, ProcessStartNs: 123_450_000_000, CgroupID: 77, TimestampNs: at.UnixNano()}
}

func TestCorrelationArmFor(t *testing.T) {
	evt := corrEvent("openat", time.Now())
	ev := correlationEventOf(evt)
	for name, tc := range map[string]struct {
		rule *tracefilter.CorrelationRule
		ok   bool
		want lsmArmSpec
	}{
		"exec by a web server child": {
			corrChain("process", cond("event_name", "eq", "execve"), cond("parent_comm", "in", []string{"nginx", "php-fpm"})), true,
			lsmArmSpec{Key: lsmArmKey{TGID: 4242, StartTicks: 12345}, Hooks: 1 << lsmHookExec, Within: time.Minute}},
		"egress to a public address": {
			corrChain("process", cond("event_name", "in", []any{"connect", "sendto"}), cond("dest_scope", "eq", "public")), true,
			lsmArmSpec{Key: lsmArmKey{TGID: 4242, StartTicks: 12345}, Hooks: 1<<lsmHookConnect | 1<<lsmHookSend, Public: true, Within: time.Minute}},
		"cgroup": {
			corrChain("cgroup", cond("event_name", "eq", "connect")), true,
			lsmArmSpec{Key: lsmArmKey{Cgroup: 77}, Hooks: 1 << lsmHookConnect, Within: time.Minute}},
		"parent the process does not have": {corrChain("process", cond("event_name", "eq", "execve"), cond("parent_comm", "eq", "nginx")), false, lsmArmSpec{}},
		"process attribute on a cgroup":    {corrChain("cgroup", cond("event_name", "eq", "execve"), cond("comm", "eq", "sh")), false, lsmArmSpec{}},
		"filename condition":               {corrChain("process", cond("event_name", "eq", "openat"), cond("filename", "starts_with", "/etc/")), false, lsmArmSpec{}},
		"private destination":              {corrChain("process", cond("event_name", "eq", "connect"), cond("dest_scope", "eq", "private")), false, lsmArmSpec{}},
		"public on a non-network step":     {corrChain("process", cond("event_name", "eq", "execve"), cond("dest_scope", "eq", "public")), false, lsmArmSpec{}},
		"no event name":                    {corrChain("process", cond("comm", "eq", "sh")), false, lsmArmSpec{}},
		"event without a hook":             {corrChain("process", cond("event_name", "eq", "clone")), false, lsmArmSpec{}},
	} {
		got, ok := correlationArmFor(tc.rule, evt, ev)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("%s: %+v %t, want %+v %t", name, got, ok, tc.want, tc.ok)
		}
	}
}

// A chain arms its last step at the stage before it, kills once when it
// completes (not twice with two chains, not when a policy killed already),
// and a chain with action escalate does neither.
func TestApplyCorrelation(t *testing.T) {
	three := &tracefilter.CorrelationRule{
		ID: "k", Name: "Drop_Chmod_Exec", Entity: "process", MaxSpan: 5 * time.Minute, Action: tracefilter.CorrelationActionKill,
		Stages: []tracefilter.CorrelationStage{
			{Conditions: []tracefilter.CorrelationCondition{cond("event_name", "eq", "openat")}},
			{Within: time.Minute, Conditions: []tracefilter.CorrelationCondition{cond("event_name", "eq", "chmod")}},
			{Within: time.Minute, Conditions: []tracefilter.CorrelationCondition{cond("event_name", "eq", "execve")}},
		},
	}
	twin := *three
	twin.ID = "k2"
	escalate := *three
	escalate.ID, escalate.Action = "e", tracefilter.CorrelationActionEscalate
	engine := tracefilter.NewCorrelationEngine(three, &twin, &escalate)
	var kills, armed, disarmed, released []string
	var deniedKills []bool
	releaseDenies := false
	fx := correlationEffects{
		kill: func(_ *TraceEvent, rule *tracefilter.CorrelationRule, stepDenied bool) {
			kills = append(kills, rule.Label())
			deniedKills = append(deniedKills, stepDenied)
		},
		arm:    func(_ *TraceEvent, a lsmArmSpec, id string) { armed = append(armed, id) },
		disarm: func(_ lsmArmKey, id string) { disarmed = append(disarmed, id) },
		release: func(_ *TraceEvent, _ lsmArmKey, id string) bool {
			released = append(released, id)
			return releaseDenies && id == "k2" // one of two chains held the step
		},
	}
	apply := func(evt *TraceEvent) { ev := correlationEventOf(evt); applyCorrelation(evt, ev, engine.Steps(ev), fx) }
	base := time.Now()
	apply(corrEvent("openat", base))
	if len(armed) != 0 || len(kills) != 0 || len(disarmed) != 2 {
		t.Fatalf("after stage 0: armed %v disarmed %v kills %v", armed, disarmed, kills)
	}
	disarmed = nil
	apply(corrEvent("chmod", base.Add(time.Second)))
	if len(armed) != 2 || len(disarmed) != 0 || len(kills) != 0 {
		t.Fatalf("after stage 1: armed %v disarmed %v kills %v", armed, disarmed, kills)
	}
	apply(corrEvent("execve", base.Add(2*time.Second)))
	// The completing step releases the arms (they outlive it briefly), it
	// does not take them away; the kill names the first chain.
	if len(kills) != 1 || kills[0] != "Drop_Chmod_Exec" || len(released) != 2 || len(disarmed) != 0 || deniedKills[0] {
		t.Fatalf("completion: kills %v (denied %v) released %v disarmed %v", kills, deniedKills, released, disarmed)
	}
	// Denied by the arm of either chain: the kill hears of it.
	engine = tracefilter.NewCorrelationEngine(three, &twin)
	kills, deniedKills, releaseDenies = nil, nil, true
	apply(corrEvent("openat", base))
	apply(corrEvent("chmod", base.Add(time.Second)))
	apply(corrEvent("execve", base.Add(2*time.Second)))
	if len(kills) != 1 || !deniedKills[0] {
		t.Fatalf("step denied by the second chain's arm: kills %v denied %v", kills, deniedKills)
	}
	releaseDenies = false

	// A chain that starts over takes its arm away.
	engine = tracefilter.NewCorrelationEngine(three)
	armed, disarmed, released, kills = nil, nil, nil, nil
	apply(corrEvent("openat", base))
	apply(corrEvent("chmod", base.Add(time.Second)))
	apply(corrEvent("openat", base.Add(2*time.Second)))
	if len(armed) != 1 || len(disarmed) != 2 || len(released) != 0 {
		t.Fatalf("restart: armed %v disarmed %v released %v", armed, disarmed, released)
	}

	// Killed by a policy already: no second kill.
	engine = tracefilter.NewCorrelationEngine(three)
	kills = nil
	apply(corrEvent("openat", base))
	apply(corrEvent("chmod", base.Add(time.Second)))
	killed := corrEvent("execve", base.Add(2*time.Second))
	killed.Action = ActionKill
	apply(killed)
	if len(kills) != 0 {
		t.Fatalf("killed by a policy already, killed again: %v", kills)
	}
}

// The root cgroup is never armed: on a cgroup v1 host it holds every process.
func TestCorrelationArmSkipsRootCgroup(t *testing.T) {
	evt := corrEvent("openat", time.Now())
	evt.CgroupID = 1
	if a, ok := correlationArmFor(corrChain("cgroup", cond("event_name", "eq", "connect")), evt, correlationEventOf(evt)); ok {
		t.Errorf("root cgroup armed: %+v", a)
	}
}
