//go:build linux

package ebpf

import (
	"io"
	"log"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// The manager keeps the times of its policies and chains on the clock the
// kernel stamps events with.
func TestTraceManagerActsOnEventsSinceTheyCame(t *testing.T) {
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	before, err := monotonicNow()
	if err != nil {
		t.Fatal(err)
	}
	if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 1, Name: "files", Enabled: true,
		MatchFilename: "/srv/d/", Action: "kill"}}); err != nil {
		t.Fatal(err)
	}
	after, _ := monotonicNow()
	for at, want := range map[uint64]uint32{before - 1: ActionMonitor, after: ActionKill} {
		if got, _ := tm.policyEngine.Evaluate(TraceEvent{EventName: "openat", Filename: "/srv/d/f", MonotonicNs: at}); got != want {
			t.Errorf("event at %d: %s, want %s", at, actionName(got), actionName(want))
		}
	}

	rules := []*tracefilter.CorrelationRule{{ID: "c", Name: "chain", Action: tracefilter.CorrelationActionKill,
		Entity: tracefilter.CorrelateByProcess, MaxSpan: time.Minute, Stages: []tracefilter.CorrelationStage{
			{Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "openat"}}},
			{Within: time.Minute, Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "connect"}}},
		}}}
	before, _ = monotonicNow()
	tm.SetCorrelationRules(rules)
	after, _ = monotonicNow()
	open := func(at uint64) int {
		tm.correlate(&TraceEvent{EventName: "openat", PID: 100, MonotonicNs: at, TimestampNs: time.Now().UnixNano()})
		return len(tm.correlation.Load().LiveChains(time.Now()))
	}
	if n := open(before - 1); n != 0 {
		t.Errorf("an event from before the chain started it (%d)", n)
	}
	tm.SetCorrelationRules(rules) // the same again: the time stands
	if n := open(after); n != 1 {
		t.Errorf("an event since the chain came did not start it (%d)", n)
	}
}
