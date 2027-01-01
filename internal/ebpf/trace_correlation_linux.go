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

// loadedChain is one version of a kill chain: engine holds how far processes
// are in it, since the kernel time it has run unchanged from.
type loadedChain struct {
	rule   *tracefilter.CorrelationRule // with the current name
	engine *tracefilter.CorrelationEngine
	since  uint64
	offset time.Duration // the bootOffset of the time engine was made
}

// steps is what ev, the engine view of an event at the kernel time at, does in
// the chain. An event's wall time moves with a change of the wall clock, so the
// time between steps is measured on the kernel's clock. The engine drops old
// progress by the time that has passed since it was made: hence its own offset.
func (c *loadedChain) steps(ev tracefilter.CorrelationEvent, at uint64) []tracefilter.CorrelationStep {
	if at != 0 {
		ev.Timestamp = time.Unix(0, i64FromU64(at)+int64(c.offset))
	}
	return c.engine.Steps(ev)
}

// chainSet is the kill chains the agent ran from a kernel time on.
type chainSet struct {
	chains []*loadedChain
	rules  []*tracefilter.CorrelationRule // of chains, built once
	from   uint64
}

// chainSetsKept bounds the sets kept.
const chainSetsKept = 64

// SetCorrelationRules replaces the kill chains the agent runs on its events
// (none: nil or empty). A chain whose ID and definition stay (the name may
// change) keeps its progress and arms. A new or changed one starts over, and
// the version it replaces keeps its rule, without progress, for the events of
// its time (correlate): chainSetsKept sets, no longer than the Kill versions of
// the policies (retimeLocked).
func (tm *TraceManager) SetCorrelationRules(rules []*tracefilter.CorrelationRule) {
	digest, _ := json.Marshal(rules)
	tm.correlationMu.Lock()
	defer tm.correlationMu.Unlock()
	if string(digest) == tm.correlationDigest {
		return
	}
	tm.correlationDigest = string(digest)
	var sets []chainSet
	var before []*loadedChain
	if loaded := tm.correlation.Load(); loaded != nil {
		sets = slices.Clone(*loaded)
		before = sets[len(sets)-1].chains
	}
	now, offset := tm.policyEngine.now(), bootOffset()
	chains := make([]*loadedChain, 0, len(rules))
	kept, keptIDs := map[*tracefilter.CorrelationEngine]bool{}, map[string]bool{}
	for _, r := range rules {
		c := &loadedChain{rule: r, since: now, offset: offset}
		if i := slices.IndexFunc(before, func(b *loadedChain) bool {
			return !kept[b.engine] && b.rule.ID == r.ID && sameChain(b.rule, r)
		}); i >= 0 {
			c.engine, c.since, c.offset = before[i].engine, before[i].since, before[i].offset
			kept[c.engine], keptIDs[r.ID] = true, true
		} else {
			c.engine = tracefilter.NewCorrelationEngine(r)
		}
		chains = append(chains, c)
	}
	fresh := map[*tracefilter.CorrelationEngine]*tracefilter.CorrelationEngine{}
	for _, b := range before {
		if !kept[b.engine] {
			fresh[b.engine] = tracefilter.NewCorrelationEngine(b.rule)
		}
	}
	for i := range sets {
		sets[i].chains = slices.Clone(sets[i].chains) // a published set never changes
		for j, c := range sets[i].chains {
			if e := fresh[c.engine]; e != nil {
				sets[i].chains[j] = &loadedChain{rule: c.rule, engine: e, since: c.since, offset: offset}
			}
		}
	}
	sets = append(sets, chainSet{chains: chains, rules: slices.Clone(rules), from: now})
	for len(sets) > 1 && (len(sets) > chainSetsKept || sets[1].from+pastVersionsAge < now) {
		sets = sets[1:]
	}
	tm.clearLSMArms(keptIDs, func() {
		tm.correlation.Store(&sets)
		tm.correlationRules.Store(int32(len(rules)))
		tm.correlationKills.Store(len(rules) > 0)
	})
	tm.refreshLSMEnabled()
	tm.log.Printf("correlation enforcement: %d kill chains, %d unchanged", len(rules), len(keptIDs))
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
// a chain one step from completion arms that step in BPF-LSM. evt is a step of
// a chain in force only when it happened after that version of it came; else
// only of the version of its time, while that is kept. The ring readers call
// it, so it does not take correlationMu.
func (tm *TraceManager) correlate(evt *TraceEvent, at uint64) {
	loaded := tm.correlation.Load()
	if loaded == nil {
		return
	}
	sets := *loaded
	last := len(sets) - 1
	current := sets[last]
	if len(current.chains) == 0 {
		return
	}
	i := last
	for i >= 0 && at < sets[i].from {
		i--
	}
	// Every chain in force takes an event from after the last change, with no
	// list to build.
	live, rules := current.chains, current.rules
	var late []*loadedChain
	if i < last {
		live, rules = nil, nil
		for _, c := range current.chains {
			if at >= c.since {
				live, rules = append(live, c), append(rules, c.rule)
			}
		}
		if i >= 0 {
			for _, c := range sets[i].chains {
				if !slices.ContainsFunc(current.chains, func(n *loadedChain) bool { return n.engine == c.engine }) {
					late, rules = append(late, c), append(rules, c.rule)
				}
			}
		}
	}
	ev := correlationEventOf(evt)
	if !anyStageMatches(rules, ev) {
		return
	}
	if view := tm.correlationView.Load(); view != nil {
		var suppressed, ok bool
		if ev, suppressed, ok = (*view)(evt); !ok || suppressed {
			return // ingest drops it before correlating
		}
	}
	var steps []tracefilter.CorrelationStep
	for _, c := range live {
		for _, s := range c.steps(ev, evt.MonotonicNs) {
			s.Rule = c.rule // the engine may hold an earlier name
			steps = append(steps, s)
		}
	}
	// runs tells whether the version of chain id that evt stepped still runs.
	runs := func(id string) func() bool {
		engine := live[slices.IndexFunc(live, func(c *loadedChain) bool { return c.rule.ID == id })].engine
		return func() bool {
			now := *tm.correlation.Load()
			return slices.ContainsFunc(now[len(now)-1].chains, func(c *loadedChain) bool { return c.engine == engine })
		}
	}
	applyCorrelation(evt, ev, steps, correlationEffects{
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
			// The window runs from the event, not from when the agent read it,
			// on the kernel's clock: a step of the wall clock changes nothing.
			if now := tm.policyEngine.now(); now > evt.MonotonicNs {
				a.Within -= time.Duration(i64FromU64(now - evt.MonotonicNs))
			}
			if a.Within <= 0 {
				return
			}
			if err := tm.armLSM(a, ruleID, runs(ruleID)); err != nil {
				tm.log.Printf("correlation chain %s: arm of its last step failed: %v", ruleID, err)
				return
			}
			tm.correlationArmed.Add(1)
		},
		disarm: func(key lsmArmKey, ruleID string) {
			if err := tm.disarmLSM(key, ruleID, runs(ruleID)); err != nil {
				tm.log.Printf("correlation chain %s: removing an arm failed: %v", ruleID, err)
			}
		},
		release: func(evt *TraceEvent, key lsmArmKey, ruleID string) bool {
			denied, err := tm.releaseLSMArm(evt, key, ruleID, runs(ruleID))
			if err != nil {
				tm.log.Printf("correlation chain %s: ending an arm failed: %v", ruleID, err)
			}
			return denied
		},
	})
	var lateSteps []tracefilter.CorrelationStep
	for _, c := range late {
		lateSteps = append(lateSteps, c.steps(ev, evt.MonotonicNs)...)
	}
	tm.completeLate(evt, lateSteps, current.rules)
}

// completeLate acts on the chains an event completed as they stood when it
// happened, versions no longer in force: one that is in force unchanged kills,
// a changed one is logged, and one disabled or deleted does nothing.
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
			tm.killForChain(evt, inForce[i], false) // no arm outlived the change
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

// killForChain kills the process of evt for the chain it completed.
func (tm *TraceManager) killForChain(evt *TraceEvent, rule *tracefilter.CorrelationRule, stepDenied bool) {
	evt.Action, evt.ActionName, evt.PolicyID = ActionKill, actionName(ActionKill), 0
	tm.policyEngine.RecordCorrelationKill(rule.Label(), *evt, stepDenied)
	tm.correlationKilled.Add(1)
	tm.killUnlessProtected(evt, 0, rule)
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
