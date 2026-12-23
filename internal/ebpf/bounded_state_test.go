package ebpf

import (
	"math/rand/v2"
	"slices"
	"testing"
)

func TestPolicyOrderIsStable(t *testing.T) {
	pe := NewPolicyEngine()
	var first uint32
	for i := range 20 {
		p := addPolicy(t, pe, EnforcementPolicy{Name: "p", Enabled: true, Action: "alert", MatchComm: "nc"})
		if i == 0 {
			first = p.ID
		}
	}
	for range 5 {
		ids := []uint32{}
		for _, p := range pe.ListPolicies() {
			ids = append(ids, p.ID)
		}
		if !slices.IsSorted(ids) {
			t.Fatalf("policies listed out of order: %v", ids)
		}
		if _, id := pe.Evaluate(TraceEvent{EventName: "execve", Comm: "nc"}); id != first {
			t.Fatalf("policy %d won, want the lowest ID %d", id, first)
		}
	}
}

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

// The eviction search starts where the last one ended; every way an entry
// leaves or changes rank has to keep that right. Compared with a search of the
// whole log.
func TestFullEnforcementLogEvictionOrder(t *testing.T) {
	type entry struct {
		id, severity uint32
		action       string
		cleared      bool
	}
	rank := func(e entry) int {
		return (&EnforcementLogEntry{Action: e.action, cleared: e.cleared, Event: TraceEvent{Severity: e.severity}}).logRank()
	}
	pe := NewPolicyEngine()
	pe.maxLogEntries = 8
	var want []entry
	rng := rand.New(rand.NewPCG(1, 2))
	for id := range uint32(20000) {
		switch op := rng.IntN(40); {
		case op == 0:
			pe.ClearEnforcementLog()
			for i := range want {
				want[i].cleared = true
			}
		case op == 1:
			want = want[len(pe.DrainEnforcementLog(3)):]
		case op < 6 && len(want) > 0:
			i := rng.IntN(len(want))
			pe.RecordSignalCoalesced(0, TraceEvent{PID: want[i].id, TimestampNs: int64(want[i].id)})
			want = slices.Delete(want, i, i+1)
		default:
			e := entry{id: id, severity: SevInfo, action: "alert"}
			switch rng.IntN(5) {
			case 0:
				e.action = "kill"
			case 1:
				e.severity = SevHigh
			}
			pe.appendLogLocked(EnforcementLogEntry{Action: e.action, Event: TraceEvent{PID: id, TimestampNs: int64(id), Severity: e.severity}})
			if want = append(want, e); len(want) > pe.maxLogEntries {
				victim := 0
				for i := range want {
					if rank(want[i]) < rank(want[victim]) {
						victim = i
					}
				}
				want = slices.Delete(want, victim, victim+1)
			}
		}
		got := make([]uint32, len(pe.enforcementLog))
		for i, e := range pe.enforcementLog {
			got[i] = e.Event.PID
		}
		ids := make([]uint32, len(want))
		for i, e := range want {
			ids[i] = e.id
		}
		if !slices.Equal(got, ids) {
			t.Fatalf("step %d: log %v, want %v", id, got, ids)
		}
	}
}

func TestTracePushQueueKeepsKillsUnderUrgentFlood(t *testing.T) {
	q := newTracePushQueue(4)
	q.push(TraceEvent{TID: 1, Category: "process", Action: ActionKill})
	q.push(TraceEvent{TID: 2, Category: "process", OutcomeUpdate: true})
	// setuid to 0 is CRITICAL, and any user can ask for it.
	for i := range uint32(20) {
		q.push(TraceEvent{TID: 100 + i, Category: "security", Severity: SevCritical})
		q.push(TraceEvent{TID: 200 + i, Category: "process"})
	}
	if got := tids(q.drain(0)); !equalTIDs(got, 1, 2, 118, 119) {
		t.Fatalf("drained %v, want the kill, the outcome and the newest two CRITICAL", got)
	}
}

// After a clear, what is new is shown even when the log is full of kills that
// were cleared and not yet sent.
func TestFullEnforcementLogGivesUpClearedEntriesFirst(t *testing.T) {
	pe := NewPolicyEngine()
	pe.maxLogEntries = 3
	add := func(tid, severity uint32, action string) {
		pe.appendLogLocked(EnforcementLogEntry{Action: action, Event: TraceEvent{TID: tid, Severity: severity}})
	}
	for i := range uint32(3) {
		add(i, SevInfo, "kill")
	}
	pe.ClearEnforcementLog()
	add(10, SevHigh, "alert")
	add(11, SevInfo, "alert")
	if got := pe.GetEnforcementLog(0); len(got) != 2 {
		t.Fatalf("%d entries shown after the clear, want 2", len(got))
	}
	// A CRITICAL event does not push out a kill.
	add(12, SevInfo, "kill")
	add(13, SevInfo, "kill")
	add(14, SevInfo, "kill")
	add(15, SevCritical, "alert")
	for _, e := range pe.GetEnforcementLog(0) {
		if e.Action != "kill" {
			t.Fatalf("a full log of kills took %d", e.Event.TID)
		}
	}
}

func TestShedKeepNamesLowersTheCase(t *testing.T) {
	names := shedKeepNames(policySet(EnforcementPolicy{Enabled: true, Action: "alert", MatchFilename: "/Usr/Local/"}))
	if _, ok := names["local"]; ok {
		t.Fatalf("a directory too wide to narrow was kept from shedding: %v", names)
	}
}
