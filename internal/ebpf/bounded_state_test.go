package ebpf

import (
	"slices"
	"testing"
)

func TestFullEnforcementLogKeepsKills(t *testing.T) {
	pe := NewPolicyEngine()
	pe.maxLogEntries = 5
	add := func(tid, severity uint32, action string) {
		pe.appendLogLocked(EnforcementLogEntry{Action: action, Event: TraceEvent{TID: tid, Severity: severity}})
	}
	add(1, SevInfo, "kill")
	add(2, SevCritical, "alert")
	add(3, SevHigh, "alert")
	for i := range uint32(20) {
		add(100+i, SevInfo, "alert")
	}
	shown := func() []uint32 {
		out := []uint32{}
		for _, e := range pe.GetEnforcementLog(0) {
			out = append(out, e.Event.TID)
		}
		return out
	}
	if got := shown(); !slices.Equal(got, []uint32{119, 118, 3, 2, 1}) {
		t.Fatalf("log = %v, want the kill, the critical and the HIGH entry plus the two newest", got)
	}
	// Only kills left to give up: a cheap entry does not displace one.
	for i := range uint32(5) {
		add(10+i, SevInfo, "kill")
	}
	add(200, SevInfo, "alert")
	if got := shown(); !slices.Equal(got, []uint32{14, 13, 12, 11, 10}) {
		t.Fatalf("log = %v, want the five newest kills", got)
	}
	pe.ClearEnforcementLog()
	if got := shown(); len(got) != 0 {
		t.Fatalf("cleared log still shows %v", got)
	}
	if sent := pe.DrainEnforcementLog(0); len(sent) != 5 {
		t.Fatalf("clearing kept %d entries from the control plane, want 5 sent", 5-len(sent))
	}
}

func TestTracePushQueueKeepsKillsUnderUrgentFlood(t *testing.T) {
	q := newTracePushQueue(4)
	q.push(TraceEvent{TID: 1, Category: "process", Action: ActionKill})
	q.push(TraceEvent{TID: 2, Category: "process", Severity: SevCritical})
	q.push(TraceEvent{TID: 3, Category: "process", OutcomeUpdate: true})
	for i := range uint32(20) {
		q.push(TraceEvent{TID: 100 + i, Category: "process", Severity: SevHigh})
		q.push(TraceEvent{TID: 200 + i, Category: "process"})
	}
	if got := tids(q.drain(0)); !equalTIDs(got, 1, 2, 3, 119) {
		t.Fatalf("drained %v, want the kill, the critical, the outcome and the newest HIGH", got)
	}
}
