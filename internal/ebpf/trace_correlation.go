package ebpf

import (
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// Correlation enforcement: the control plane's chains with action kill
// (tracefilter.CorrelationEnforcementCommandID) run on the agent's own event
// stream, so a chain is stopped on the host instead of only escalated at
// ingest seconds later. The event that completes a chain gets its process
// killed. While a chain stands at its last stage but one, its last step is
// armed in BPF-LSM (where denial is on) for the process or cgroup, so the
// step fails before it takes effect; any other step of the chain for that
// entity, and a change of the chain, takes the arm away. Kept portable: the
// kernel parts are in lsm_linux.go.

// CorrelationClassifier gives the engine's view of an event as ingest builds
// it: classified (paths, lineage, the detection rules), and whether ingest
// suppresses the event before correlating it. ok false: leave the event out.
// The agent sets one from its forward filter, which holds the detection
// rules; without one the raw view is used and nothing is suppressed.
type CorrelationClassifier func(evt *TraceEvent) (ev tracefilter.CorrelationEvent, suppressed, ok bool)

// correlationEventOf is the engine's view of an event from the agent's own
// fields (tracefilter.ToCorrelationEvent of the encoded event, unclassified).
func correlationEventOf(evt *TraceEvent) tracefilter.CorrelationEvent {
	return tracefilter.CorrelationEvent{
		EventName:      evt.EventName,
		Category:       evt.Category,
		Comm:           evt.Comm,
		ParentComm:     evt.ParentComm,
		Filename:       evt.Filename,
		Addr:           evt.Addr,
		ExeVerified:    evt.ExeVerified,
		Severity:       evt.Severity,
		PID:            evt.PID,
		ProcessStartNS: evt.ProcessStartNs,
		CgroupID:       evt.CgroupID,
		Timestamp:      time.Unix(0, evt.TimestampNs),
	}
}

// anyStageMatches reports whether ev meets the conditions of a stage of a
// rule. Only such an event can change a chain; the others skip the
// classification. A stage that needs the classified category or severity is
// missed when the raw event does not meet it, so such a chain may fail to
// act; it never acts on more than ingest would.
func anyStageMatches(rules []*tracefilter.CorrelationRule, ev tracefilter.CorrelationEvent) bool {
	for _, r := range rules {
		for _, st := range r.Stages {
			if tracefilter.MatchConditions(ev, st.Conditions) {
				return true
			}
		}
	}
	return false
}

// lsmArmKey names what an arm holds: a process (TGID and its start in USER_HZ
// ticks, as the kernel compares it) or a cgroup (TGID 0).
type lsmArmKey struct {
	TGID       uint32
	StartTicks uint64
	Cgroup     uint64
}

// lsmArmSpec is an arm to write: the hooks of a chain's last step for Key,
// for Within.
type lsmArmSpec struct {
	Key    lsmArmKey
	Hooks  uint64
	Public bool // connect and send only to a public address
	Within time.Duration
}

// traceNsecPerUserHZTick is TRACE_NSEC_PER_USER_HZ_TICK of wafio_trace.c.
const traceNsecPerUserHZTick = 10_000_000

// correlationArmKey is the entity of rule for evt, as the kernel tells it.
// ok false: none the kernel can hold (no process identity, or the root
// cgroup, whose arm would reach every process of a cgroup v1 host).
func correlationArmKey(rule *tracefilter.CorrelationRule, evt *TraceEvent) (lsmArmKey, bool) {
	if rule.Entity == tracefilter.CorrelateByCgroup {
		return lsmArmKey{Cgroup: evt.CgroupID}, evt.CgroupID > 1
	}
	if evt.PID <= 1 || evt.ProcessStartNs == 0 {
		return lsmArmKey{}, false
	}
	return lsmArmKey{TGID: evt.PID, StartTicks: evt.ProcessStartNs / traceNsecPerUserHZTick}, true
}

// correlationArmFor turns the last stage of rule into an arm for the entity
// of evt (ev is its engine view), the event that reached the stage before it.
// Only a last stage the kernel can hold to its meaning is armed: event names
// with a hook, a dest_scope of public, and conditions on the process (comm,
// parent_comm, exe_verified) that ev already meets for a process entity.
// Anything else is left to the kill when the chain completes. The arm holds
// the process itself, not its children: the control plane counts only the
// process's own steps.
func correlationArmFor(rule *tracefilter.CorrelationRule, evt *TraceEvent, ev tracefilter.CorrelationEvent) (lsmArmSpec, bool) {
	last := rule.Stages[len(rule.Stages)-1]
	var a lsmArmSpec
	named := false
	for _, c := range last.Conditions {
		switch c.Field {
		case "event_name":
			var names []string
			switch c.Op {
			case "eq":
				names = []string{tracefilter.ConditionString(c.Value)}
			case "in":
				names = tracefilter.ConditionStrings(c.Value)
			default:
				return a, false
			}
			named = true
			for _, n := range names {
				if h, ok := lsmEventHooks[n]; ok {
					a.Hooks |= 1 << h.hook
				}
			}
		case "dest_scope":
			v := tracefilter.ConditionString(c.Value)
			if c.Op == "in" {
				if vs := tracefilter.ConditionStrings(c.Value); len(vs) == 1 {
					v = vs[0]
				}
			}
			if (c.Op != "eq" && c.Op != "in") || v != tracefilter.DestScopePublic {
				return a, false
			}
			a.Public = true
		case "comm", "parent_comm", "exe_verified":
			// The process's own attributes: a process entity has them now
			// (a cgroup holds many processes, so it cannot be judged here).
			if rule.Entity != tracefilter.CorrelateByProcess ||
				!tracefilter.MatchConditions(ev, []tracefilter.CorrelationCondition{c}) {
				return a, false
			}
		default:
			return a, false
		}
	}
	if !named || a.Hooks == 0 {
		return a, false
	}
	if a.Public && a.Hooks&^(1<<lsmHookConnect|1<<lsmHookSend) != 0 {
		return a, false // public applies to a destination only
	}
	key, ok := correlationArmKey(rule, evt)
	if !ok {
		return a, false
	}
	a.Key = key
	a.Within = last.Within
	if a.Within <= 0 {
		a.Within = rule.MaxSpan
	}
	return a, true
}

// correlationEffects are what a chain step does on the host. release ends
// the arm of a chain that evt completed (that step's syscall may not have
// reached its LSM hook yet, so the arm outlives it briefly) and reports
// whether the arm denied evt's step; kill gets that as stepDenied.
type correlationEffects struct {
	kill    func(evt *TraceEvent, rule *tracefilter.CorrelationRule, stepDenied bool)
	arm     func(evt *TraceEvent, a lsmArmSpec, ruleID string)
	disarm  func(key lsmArmKey, ruleID string)
	release func(evt *TraceEvent, key lsmArmKey, ruleID string) (denied bool)
}

// applyCorrelation acts on the steps ev, the engine view of evt, made in the
// kill chains. A completed chain kills the process of evt once, unless a policy
// already did.
// A chain that stands at its last stage but one arms its last step; any other
// step takes the rule's arm of that entity away (the chain restarted or moved
// on).
func applyCorrelation(evt *TraceEvent, ev tracefilter.CorrelationEvent, steps []tracefilter.CorrelationStep, fx correlationEffects) {
	var completed *tracefilter.CorrelationRule
	denied := false
	for _, s := range steps {
		if !s.Rule.Kills() {
			continue
		}
		if s.Stage == len(s.Rule.Stages)-2 {
			if a, ok := correlationArmFor(s.Rule, evt, ev); ok {
				fx.arm(evt, a, s.Rule.ID)
				continue
			}
		}
		if key, ok := correlationArmKey(s.Rule, evt); ok {
			if s.Completed {
				denied = fx.release(evt, key, s.Rule.ID) || denied
			} else {
				fx.disarm(key, s.Rule.ID)
			}
		}
		if s.Completed && completed == nil {
			completed = s.Rule
		}
	}
	if completed != nil && evt.Action != ActionKill {
		fx.kill(evt, completed, denied)
	}
}
