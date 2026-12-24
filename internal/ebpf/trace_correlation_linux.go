//go:build linux

package ebpf

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// chainSet is the kill chains the agent ran from a kernel time on; a nil
// engine is none. The engine of a replaced set starts without chain state:
// only events read late build one.
type chainSet struct {
	engine *tracefilter.CorrelationEngine
	from   uint64
}

// chainSetsKept bounds the sets kept.
const chainSetsKept = 64

// SetCorrelationRules replaces the kill chains the agent runs on its events
// (none: nil or empty). The same rules again change nothing; other rules
// start the chain state over and take every arm away. The chains of before are
// kept for the events of their time (correlate): chainSetsKept sets, no longer
// than the Kill versions of the policies (retimeLocked). An event older than
// the chains kept is no step of one.
func (tm *TraceManager) SetCorrelationRules(rules []*tracefilter.CorrelationRule) {
	digest, _ := json.Marshal(rules)
	tm.correlationMu.Lock()
	defer tm.correlationMu.Unlock()
	if string(digest) == tm.correlationDigest {
		return
	}
	tm.correlationDigest = string(digest)
	var engine *tracefilter.CorrelationEngine
	if len(rules) > 0 {
		engine = tracefilter.NewCorrelationEngine(rules...)
	}
	var sets []chainSet
	if before := tm.correlation.Load(); before != nil {
		sets = slices.Clone(*before)
		// The replaced set keeps its rules, not the state of their processes.
		if last := &sets[len(sets)-1]; last.engine != nil {
			last.engine = tracefilter.NewCorrelationEngine(last.engine.Rules()...)
		}
	}
	now := tm.policyEngine.now()
	sets = append(sets, chainSet{engine: engine, from: now})
	for len(sets) > 1 && (len(sets) > chainSetsKept || sets[1].from+pastVersionsAge < now) {
		sets = sets[1:]
	}
	tm.correlation.Store(&sets)
	tm.correlationRules.Store(int32(len(rules)))
	tm.correlationKills.Store(len(rules) > 0)
	tm.clearLSMArms()
	tm.refreshLSMEnabled()
	tm.log.Printf("correlation enforcement: %d kill chains", len(rules))
}

// SetCorrelationClassifier sets how an event is classified before the kill
// chains see it (nil: the raw view, nothing suppressed).
func (tm *TraceManager) SetCorrelationClassifier(fn CorrelationClassifier) {
	if fn == nil {
		tm.correlationView.Store(nil)
		return
	}
	tm.correlationView.Store(&fn)
}

// correlate runs the kill chains on evt: a completed chain kills its process
// through the userspace kill path (protected-process guard, verified pidfd);
// a chain one step from completion arms that step in BPF-LSM.
func (tm *TraceManager) correlate(evt *TraceEvent, at uint64) {
	loaded := tm.correlation.Load()
	if loaded == nil {
		return
	}
	sets := *loaded
	i := len(sets) - 1
	engine := sets[i].engine
	for i >= 0 && at < sets[i].from {
		i--
	}
	if engine == nil || i < 0 || sets[i].engine == nil {
		return
	}
	then := sets[i].engine // the chains at the time of the event, mostly those in force
	ev := correlationEventOf(evt)
	if !anyStageMatches(then.Rules(), ev) {
		return
	}
	if view := tm.correlationView.Load(); view != nil {
		var suppressed, ok bool
		if ev, suppressed, ok = (*view)(evt); !ok || suppressed {
			return // ingest drops it before correlating
		}
	}
	// A change starts all chains over: an event from before it is a step of the
	// chains of its time only, never of those in force.
	if then != engine {
		tm.completeLate(evt, then.Steps(ev), engine.Rules())
		return
	}
	applyCorrelation(evt, ev, engine, correlationEffects{
		kill: tm.killForChain,
		arm: func(evt *TraceEvent, a lsmArmSpec, ruleID string) {
			if tm.lsm.Load() == nil {
				return // no BPF-LSM: the chain still kills when it completes
			}
			// A protected process is never killed, so its steps are never
			// denied either (the kernel exempts it only while the protected
			// set holds it).
			if a.Key.TGID != 0 && !tm.unprotected(evt) {
				return
			}
			// The window runs from the event, not from when the agent read it.
			a.Within -= time.Since(time.Unix(0, evt.TimestampNs))
			if a.Within <= 0 {
				return
			}
			if err := tm.armLSM(a, ruleID); err != nil {
				tm.log.Printf("correlation chain %s: arm of its last step failed: %v", ruleID, err)
				return
			}
			tm.correlationArmed.Add(1)
		},
		disarm: func(key lsmArmKey, ruleID string) {
			if err := tm.disarmLSM(key, ruleID); err != nil {
				tm.log.Printf("correlation chain %s: removing an arm failed: %v", ruleID, err)
			}
		},
		release: func(evt *TraceEvent, key lsmArmKey, ruleID string) bool {
			denied, err := tm.releaseLSMArm(evt, key, ruleID)
			if err != nil {
				tm.log.Printf("correlation chain %s: ending an arm failed: %v", ruleID, err)
			}
			return denied
		},
	})
}

// completeLate acts on the chains an event completed as they stood when it
// happened: one still in force unchanged kills, a changed one is logged, and
// one disabled or deleted does nothing.
func (tm *TraceManager) completeLate(evt *TraceEvent, steps []tracefilter.CorrelationStep, inForce []*tracefilter.CorrelationRule) {
	if evt.Action == ActionKill {
		return // a policy killed already
	}
	changed := ""
	for _, s := range steps {
		if !s.Completed || !s.Rule.Kills() {
			continue
		}
		if i := slices.IndexFunc(inForce, func(r *tracefilter.CorrelationRule) bool { return sameChain(r, s.Rule) }); i >= 0 {
			tm.killForChain(evt, inForce[i].Label(), false) // no arm outlived the change
			return
		}
		if slices.ContainsFunc(inForce, func(r *tracefilter.CorrelationRule) bool { return r.ID == s.Rule.ID }) {
			changed = s.Rule.Label()
		}
	}
	if changed != "" {
		tm.policyEngine.RecordSparedChain(changed, *evt)
	}
}

// sameChain reports whether a and b are alike in all but name and ID.
func sameChain(a, b *tracefilter.CorrelationRule) bool {
	other := *b
	other.ID, other.Name = a.ID, a.Name
	return reflect.DeepEqual(*a, other)
}

// killForChain kills the process of evt for the chain label it completed.
func (tm *TraceManager) killForChain(evt *TraceEvent, label string, stepDenied bool) {
	evt.Action, evt.ActionName, evt.PolicyID = ActionKill, actionName(ActionKill), 0
	tm.policyEngine.RecordCorrelationKill(label, *evt, stepDenied)
	tm.correlationKilled.Add(1)
	tm.userspaceKill(evt, 0)
}

// unprotected reports whether the process of evt is known not to be protected.
// A check that does not answer in time counts as protected: nothing is armed,
// and the chain still kills when it completes.
func (tm *TraceManager) unprotected(evt *TraceEvent) bool {
	proc, pid, comm := tm.proc(), evt.PID, evt.Comm
	reason, verify := tm.protected.protectedByLinks(proc, pid, os.Getpid(), comm)
	if !verify {
		return reason == ""
	}
	var checked string
	done := tm.checks.run(pid, func() { checked = tm.protected.protectedPIDReason(proc, pid, os.Getpid(), comm) })
	return done == checkDone && checked == ""
}
