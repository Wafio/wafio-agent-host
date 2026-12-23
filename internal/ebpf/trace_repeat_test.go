package ebpf

import (
	"errors"
	"testing"
	"time"
)

// A policy that keeps matching a process it may not kill must not push the
// kills and alerts out of the log.
func TestRepeatedFailedKillsLeaveTheLogFirst(t *testing.T) {
	refused := errors.New("refusing to kill protected process: journald")
	pe := NewPolicyEngine()
	pe.maxLogEntries = 8
	done := TraceEvent{PID: 100, TimestampNs: 1}
	pe.RecordCorrelationKill("delivered", done, false)
	pe.RecordSignalOutcome(0, done, nil)
	pe.appendLogLocked(EnforcementLogEntry{Action: "alert", Event: TraceEvent{PID: 200}})
	for i := range 100 {
		// Refused here, in the kernel, and as a late outcome.
		evt := TraceEvent{PID: 300, ProcessStartNs: 7, TimestampNs: int64(10 + i)}
		pe.RecordCorrelationKill("chain", evt, false)
		pe.RecordSignalOutcome(0, evt, refused)
		kernel := evt
		kernel.Action, kernel.PolicyID, kernel.SignalOutcome, kernel.SignalError = ActionKill, 1, "failed", -1
		pe.RecordKernelEnforcement(kernel)
		pe.RecordSignalOutcome(2, evt, refused)
	}
	var kept, alerts int
	for _, e := range pe.GetEnforcementLog(0) {
		switch {
		case e.Event.PID == 100 && e.Success:
			kept++
		case e.Event.PID == 200:
			alerts++
		}
	}
	if kept != 1 || alerts != 1 {
		t.Fatalf("%d delivered kills and %d alerts left, want 1 and 1", kept, alerts)
	}
}

// Repeats are not folded: each attempt is one entry for the control plane.
func TestEveryFailedKillIsSent(t *testing.T) {
	pe := NewPolicyEngine()
	evt := TraceEvent{PID: 300, ProcessStartNs: 7}
	for i := range 10 {
		evt.TimestampNs = int64(i)
		pe.RecordSignalOutcome(1, evt, errors.New("refused"))
	}
	if got := pe.DrainEnforcementLog(0); len(got) != 10 {
		t.Fatalf("%d entries sent, want 10", len(got))
	}
}

func TestRepeatFilter(t *testing.T) {
	var f repeatFilter
	k := repeatKey{policyID: 1, pid: 2, start: 3, line: "x"}
	now := time.Unix(1000, 0)
	for i := range 5 {
		first, left := f.note(k, now.Add(time.Duration(i)*time.Second))
		if first != (i == 0) || left != 0 {
			t.Fatalf("occurrence %d: first %t, %d left", i, first, left)
		}
	}
	if first, left := f.note(k, now.Add(repeatWindow)); !first || left != 4 {
		t.Fatalf("after the window: first %t, %d left", first, left)
	}
	for pid := range uint32(3 * maxRepeatKeys) {
		f.note(repeatKey{pid: pid + 10}, now.Add(repeatWindow))
		if len(f.seen) > maxRepeatKeys {
			t.Fatalf("%d keys held", len(f.seen))
		}
	}
}
