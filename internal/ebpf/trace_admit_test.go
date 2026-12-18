package ebpf

import (
	"bytes"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// admitByTID is a TraceAdmit hook: a TID whose last digit is below heldBelow
// is held back, any other event is encoded as "e<tid>". It counts its calls.
func admitByTID(heldBelow uint32, calls *atomic.Int64) TraceAdmit {
	return func(evt TraceEvent) ([]byte, bool) {
		calls.Add(1)
		if evt.TID%10 < heldBelow {
			return nil, true
		}
		return []byte("e" + strconv.Itoa(int(evt.TID))), false
	}
}

// An event the hook holds back reaches the query rings and nothing else: no
// queue slot, no queue drop, no urgent flag. The events it keeps queue once,
// with the bytes the hook made, and each event is decided once.
func TestTraceAdmitHoldsEventsBackFromTheQueue(t *testing.T) {
	s := newTraceEventStore(200, 200, 100)
	var calls atomic.Int64
	s.setAdmit(admitByTID(7, &calls))
	for i := range 100 {
		s.record(TraceEvent{TID: uint32(i), Category: "process", Severity: SevHigh}, "process")
	}
	if got := calls.Load(); got != 100 {
		t.Fatalf("hook ran %d times for 100 events", got)
	}
	if got := len(s.filter("process", 0, 0)); got != 100 {
		t.Fatalf("category ring holds %d events, want all 100", got)
	}
	if got := len(s.filter("", 0, 0)); got != 100 {
		t.Fatalf("recent ring holds %d events, want all 100", got)
	}
	if n := s.push.len(); n != 30 {
		t.Fatalf("queue holds %d events, want the 30 the hook kept", n)
	}
	if lost := s.push.dropped(); lost != [traceClassCount]uint64{} {
		t.Fatalf("held events counted as queue drops: %v", lost)
	}
	items := s.push.drainQueued(0)
	if len(items) != 30 {
		t.Fatalf("drained %d, want 30", len(items))
	}
	for i, item := range items {
		tid := i/3*10 + 7 + i%3
		if want := []byte("e" + strconv.Itoa(tid)); !bytes.Equal(item.Encoded, want) || item.Class != TraceClassSignificant || item.Event.TID != 0 {
			t.Fatalf("item %d = %+v, want bytes %q, class significant and an empty event", i, item, want)
		}
	}
	if calls.Load() != 100 || s.push.len() != 0 {
		t.Fatalf("draining decided again or left events: calls=%d len=%d", calls.Load(), s.push.len())
	}
}

// Without a hook, or when the hook leaves an event undecided (no filter held,
// the event does not encode), the event is queued as before and decided at
// the drain.
func TestTraceAdmitUndecidedEventsKeepTheDrainPath(t *testing.T) {
	undecided := func(TraceEvent) ([]byte, bool) { return nil, false }
	for name, hook := range map[string]TraceAdmit{"no hook": nil, "undecided": undecided} {
		s := newTraceEventStore(10, 10, 10)
		s.setAdmit(hook)
		s.record(TraceEvent{TID: 5, Category: "file", Filename: "/etc/passwd"}, "file")
		items := s.push.drainQueued(0)
		if len(items) != 1 || items[0].Encoded != nil || items[0].Event.TID != 5 || items[0].Event.Filename != "/etc/passwd" ||
			items[0].Class != items[0].Event.QueuedClass {
			t.Fatalf("%s: drained %+v, want the event itself with no bytes", name, items)
		}
	}
	s := newTraceEventStore(10, 10, 10)
	s.record(TraceEvent{TID: 1}, "")
	if got := s.push.drain(0); len(got) != 1 || got[0].TID != 1 {
		t.Fatalf("drain returned %+v", got)
	}
}

// The hook runs outside the store's lock: it can read the query rings the
// local API reads, and a slow hook does not block a reader.
func TestTraceAdmitRunsOutsideTheStoreLock(t *testing.T) {
	s := newTraceEventStore(10, 10, 10)
	done := make(chan struct{})
	s.setAdmit(func(TraceEvent) ([]byte, bool) {
		s.filter("", 0, 0)
		s.since(0, 0)
		s.end()
		return []byte("x"), false
	})
	go func() {
		defer close(done)
		s.record(TraceEvent{TID: 1}, "")
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("record blocked: the hook ran under the store lock")
	}

	release := make(chan struct{})
	entered := make(chan struct{})
	s.setAdmit(func(TraceEvent) ([]byte, bool) {
		close(entered)
		<-release
		return nil, false
	})
	go s.record(TraceEvent{TID: 2}, "")
	<-entered
	read := make(chan struct{})
	go func() {
		s.filter("", 0, 0)
		close(read)
	}()
	select {
	case <-read:
	case <-time.After(5 * time.Second):
		t.Fatal("a reader of the query ring waited for a running hook")
	}
	close(release)
}

// setAdmit returns only when no call of the old hook is running, so after
// SetTraceAdmit(nil) the old hook decides nothing more.
func TestTraceAdmitSetWaitsForDecisionInFlight(t *testing.T) {
	s := newTraceEventStore(10, 10, 10)
	release := make(chan struct{})
	entered := make(chan struct{})
	var late atomic.Bool
	var cleared atomic.Bool
	s.setAdmit(func(evt TraceEvent) ([]byte, bool) {
		if cleared.Load() {
			late.Store(true)
		}
		if evt.TID == 1 {
			close(entered)
			<-release
		}
		return nil, true
	})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); s.record(TraceEvent{TID: 1}, "") }()
	<-entered
	go func() {
		defer wg.Done()
		s.setAdmit(nil)
		cleared.Store(true)
	}()
	time.Sleep(50 * time.Millisecond)
	if cleared.Load() {
		t.Fatal("setAdmit returned while a decision was running")
	}
	close(release)
	wg.Wait()
	s.record(TraceEvent{TID: 3}, "")
	if late.Load() {
		t.Fatal("the old hook decided an event after setAdmit returned")
	}
	if items := s.push.drainQueued(0); len(items) != 1 || items[0].Event.TID != 3 {
		t.Fatalf("after the hook was removed: %+v, want event 3 queued undecided", items)
	}
}

// Urgent events stay urgent: a kept one makes the telemetry loop send at the
// next tick, a held one is not sent and does not. The queue still drains in
// the order the events were recorded, across classes and across encoded and
// undecided events.
func TestTraceAdmitKeepsUrgencyAndOrder(t *testing.T) {
	s := newTraceEventStore(20, 20, 20)
	s.setAdmit(func(evt TraceEvent) ([]byte, bool) {
		switch evt.TID {
		case 1:
			return nil, true // urgent, held back
		case 2, 4:
			return []byte("e" + strconv.Itoa(int(evt.TID))), false
		}
		return nil, false
	})
	s.record(TraceEvent{TID: 1, Category: "process", Severity: SevCritical}, "process")
	if s.push.hasUrgent() {
		t.Fatal("a held urgent event makes the queue urgent")
	}
	s.record(TraceEvent{TID: 2, Category: "file", Severity: SevInfo}, "file")
	s.record(TraceEvent{TID: 3, Category: "process", Severity: SevInfo}, "process")
	if s.push.hasUrgent() {
		t.Fatal("queue urgent with no urgent event kept")
	}
	s.record(TraceEvent{TID: 4, Category: "process", Severity: SevHigh}, "process")
	if !s.push.hasUrgent() {
		t.Fatal("a kept HIGH event is not urgent")
	}
	items := s.push.drainQueued(0)
	var order []uint32
	for _, item := range items {
		if item.Encoded != nil {
			n, _ := strconv.Atoi(string(item.Encoded[1:]))
			order = append(order, uint32(n))
		} else {
			order = append(order, item.Event.TID)
		}
	}
	if !equalTIDs(order, 2, 3, 4) {
		t.Fatalf("drain order %v, want 2 3 4", order)
	}
	if items[0].Class != TraceClassNoise || items[1].Class != TraceClassSignificant {
		t.Fatalf("classes %v %v, want noise then significant", items[0].Class, items[1].Class)
	}
	if s.push.hasUrgent() {
		t.Fatal("urgent after the drain")
	}
}

// Encoded events take queue slots like any other and are dropped by class
// when the queue is full: the oldest noise first, counted as queue drops.
func TestTraceAdmitEncodedEventsFollowTheDropRules(t *testing.T) {
	q := newTracePushQueue(3)
	for i := range 5 {
		q.pushEncoded(noiseEvt(uint32(i)), []byte{byte('a' + i)})
	}
	q.pushEncoded(keptEvt(9), []byte("k"))
	got := q.drainQueued(0)
	if len(got) != 3 || string(got[0].Encoded) != "d" || string(got[1].Encoded) != "e" || string(got[2].Encoded) != "k" {
		t.Fatalf("drained %+v, want d e k", got)
	}
	if lost := q.dropped(); lost[TraceClassNoise] != 3 || lost[TraceClassSignificant] != 0 {
		t.Fatalf("dropped %v, want 3 noise", lost)
	}
}

// With the real traffic mix of a host where the filter holds back 70 % of
// the events, a batch of 500 holds 500 events that go on the wire. Without
// the decision before the queue the same 500 hold 150.
func TestTraceAdmitBatchOfFiveHundredIsAllOnTheWire(t *testing.T) {
	const produced, batch = 5000, 500
	var calls atomic.Int64
	deciding := newTraceEventStore(100, 100, tracePushQueueCap)
	deciding.setAdmit(admitByTID(7, &calls))
	plain := newTraceEventStore(100, 100, tracePushQueueCap)
	for i := range produced {
		evt := TraceEvent{TID: uint32(i), Category: "process"}
		deciding.record(evt, "process")
		plain.record(evt, "process")
	}
	items := deciding.push.drainQueued(batch)
	wire := 0
	for _, item := range items {
		if item.Encoded != nil {
			wire++
		}
	}
	if len(items) != batch || wire != batch {
		t.Fatalf("batch holds %d events, %d on the wire, want %d of %d", len(items), wire, batch, batch)
	}
	if left := deciding.push.len(); left != produced*3/10-batch {
		t.Fatalf("%d events left queued, want %d", left, produced*3/10-batch)
	}
	// Plain queue: the same batch, decided at the drain with the same rule.
	wire = 0
	for _, item := range plain.push.drainQueued(batch) {
		if item.Event.TID%10 >= 7 {
			wire++
		}
	}
	if wire != 150 {
		t.Fatalf("batch decided at the drain holds %d events on the wire, want 150", wire)
	}
}

// BenchmarkTraceAdmitRecord is the cost of record with a hook that keeps 30 %
// of the events; the hook's own work (encoding, the filter) is not part of it.
func BenchmarkTraceAdmitRecord(b *testing.B) {
	var calls atomic.Int64
	s := newTraceEventStore(5000, 1000, tracePushQueueCap)
	s.setAdmit(admitByTID(7, &calls))
	evt := TraceEvent{Category: "file", Filename: "/usr/lib/x86_64-linux-gnu/libc.so.6"}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		evt.TID = uint32(i)
		s.record(evt, "file")
		if i%1000 == 999 {
			s.push.drainQueued(0)
		}
	}
}
