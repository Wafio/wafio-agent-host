package ebpf

import (
	"slices"
	"testing"
)

// A full queue drops marked events after all others that are not urgent, and takes their marks back.
func TestTracePushQueueKeepsMarkedEvents(t *testing.T) {
	q := newTracePushQueue(3)
	var unmarked []uint64
	q.setUnmark(func(mark uint64) { unmarked = append(unmarked, mark) })
	q.pushMarked(noiseEvt(1), nil, nil, 11)
	q.pushMarked(keptEvt(2), nil, []byte("{}"), 12) // encoded before the queue
	q.push(keptEvt(3))
	for tid := uint32(4); tid < 8; tid++ {
		q.push(keptEvt(tid)) // significant events push out each other, not the marked ones
	}
	q.push(noiseEvt(8)) // and noise does not push out anything
	urgent := TraceEvent{TID: 9, Category: "process", Severity: SevHigh}
	q.push(urgent)
	if len(unmarked) != 0 {
		t.Fatalf("marks taken back while unmarked events were queued: %v", unmarked)
	}
	var tidsKept []uint32
	var marks []uint64
	for _, item := range q.drainQueued(0) {
		tidsKept, marks = append(tidsKept, item.Event.TID), append(marks, item.Mark)
	}
	// An encoded event comes back without its fields.
	if !equalTIDs(tidsKept, 1, 0, 9) || !slices.Equal(marks, []uint64{11, 12, 0}) {
		t.Fatalf("kept %v with marks %v", tidsKept, marks)
	}

	// Full of urgent events: a marked one is refused; full of marked ones: the oldest goes.
	for tid := range uint32(3) {
		q.push(TraceEvent{TID: tid, Category: "process", Severity: SevHigh})
	}
	q.pushMarked(noiseEvt(10), nil, nil, 13)
	q.drainQueued(0)
	for mark := range uint64(4) {
		q.pushMarked(noiseEvt(uint32(mark)), nil, nil, 20+mark)
	}
	if !slices.Equal(unmarked, []uint64{13, 20}) {
		t.Fatalf("marks taken back %v, want 13 and 20", unmarked)
	}
}

// The marker is asked on the way into a long queue only, before the admit hook.
func TestTraceEventStoreMarksAheadOfABacklog(t *testing.T) {
	s := newTraceEventStore(10, 10, 10)
	s.admitBacklog = 2
	var asked []uint32
	s.setMarks(TraceMarks{Mark: func(evt TraceEvent, _ *Program) uint64 {
		asked = append(asked, evt.TID)
		return uint64(evt.TID)
	}})
	s.setAdmit(func(evt TraceEvent, _ *Program) ([]byte, bool) {
		asked = append(asked, 100+evt.TID)
		return nil, false
	})
	for tid := uint32(1); tid <= 3; tid++ {
		s.record(keptEvt(tid), "process")
	}
	var marks []uint64
	for _, item := range s.push.drainQueued(0) {
		marks = append(marks, item.Mark)
	}
	if !equalTIDs(asked, 3, 103) || !slices.Equal(marks, []uint64{0, 0, 3}) {
		t.Fatalf("asked %v, queued with marks %v", asked, marks)
	}
}
