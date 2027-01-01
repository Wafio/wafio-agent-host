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
	return func(evt TraceEvent, _ *Program) ([]byte, bool) {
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

// An event whose program is still being checked is not decided on its way into the queue: the
// answer can change what is sent.
func TestTraceAdmitWaitsForTheProgram(t *testing.T) {
	s := newTraceEventStore(200, 200, 100)
	var calls atomic.Int64
	s.setAdmit(admitByTID(10, &calls))
	s.recordProgram(TraceEvent{TID: 1, Category: "process"}, "process", &Program{})
	if items := s.push.drainQueued(0); calls.Load() != 0 || len(items) != 1 || items[0].Encoded != nil {
		t.Fatalf("decided %d times, %d events queued", calls.Load(), len(items))
	}
	s.recordProgram(TraceEvent{TID: 2, Category: "process"}, "process", KnownProgram("/usr/bin/tool", true))
	if calls.Load() != 1 || s.push.len() != 0 {
		t.Fatalf("a known program: decided %d times, %d events queued", calls.Load(), s.push.len())
	}
}

// Without a hook, or when the hook leaves an event undecided (no filter held,
// the event does not encode), the event is queued as before and decided at
// the drain.
func TestTraceAdmitUndecidedEventsKeepTheDrainPath(t *testing.T) {
	undecided := func(TraceEvent, *Program) ([]byte, bool) { return nil, false }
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

// The queue is bounded by events, so it keeps no more than TraceAdmitMaxEncoded
// bytes of JSON for an event: a longer one queues undecided and the drain
// decides it. An event of exactly that length, and an event the hook holds
// back, are not affected.
func TestTraceAdmitLongJSONQueuesUndecided(t *testing.T) {
	s := newTraceEventStore(10, 10, 10)
	s.setAdmit(func(evt TraceEvent, _ *Program) ([]byte, bool) {
		switch evt.TID {
		case 1:
			return bytes.Repeat([]byte("x"), TraceAdmitMaxEncoded), false
		case 2:
			return bytes.Repeat([]byte("x"), TraceAdmitMaxEncoded+1), false
		}
		return nil, true
	})
	for tid := uint32(1); tid <= 3; tid++ {
		s.record(TraceEvent{TID: tid, Category: "file", Filename: "/etc/hosts"}, "file")
	}
	items := s.push.drainQueued(0)
	if len(items) != 2 {
		t.Fatalf("queue holds %d events, want 2: the held one is not queued", len(items))
	}
	if len(items[0].Encoded) != TraceAdmitMaxEncoded || items[0].Event.TID != 0 {
		t.Fatalf("event at the limit: %d bytes, tid %d, want its bytes and an empty event", len(items[0].Encoded), items[0].Event.TID)
	}
	if items[1].Encoded != nil || items[1].Event.TID != 2 || items[1].Event.Filename != "/etc/hosts" {
		t.Fatalf("event over the limit: %+v, want the event itself with no bytes", items[1])
	}
}

// The hook runs outside the store's lock: it can read the query rings the
// local API reads, and a slow hook does not block a reader.
func TestTraceAdmitRunsOutsideTheStoreLock(t *testing.T) {
	s := newTraceEventStore(10, 10, 10)
	done := make(chan struct{})
	s.setAdmit(func(TraceEvent, *Program) ([]byte, bool) {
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
	s.setAdmit(func(TraceEvent, *Program) ([]byte, bool) {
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
	s.setAdmit(func(evt TraceEvent, _ *Program) ([]byte, bool) {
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
	s.setAdmit(func(evt TraceEvent, _ *Program) ([]byte, bool) {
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
		q.pushEncoded(noiseEvt(uint32(i)), nil, []byte{byte('a' + i)})
	}
	q.pushEncoded(keptEvt(9), nil, []byte("k"))
	got := q.drainQueued(0)
	if len(got) != 3 || string(got[0].Encoded) != "d" || string(got[1].Encoded) != "e" || string(got[2].Encoded) != "k" {
		t.Fatalf("drained %+v, want d e k", got)
	}
	if lost := q.dropped(); lost[TraceClassNoise] != 3 || lost[TraceClassSignificant] != 0 {
		t.Fatalf("dropped %v, want 3 noise", lost)
	}
}

// With a hook that holds back 7 events in 10, a batch of 500 holds 500 events
// that go on the wire.
func TestTraceAdmitBatchOfFiveHundredIsAllOnTheWire(t *testing.T) {
	const produced, batch = 5000, 500
	var calls atomic.Int64
	s := newTraceEventStore(100, 100, tracePushQueueCap)
	s.setAdmit(admitByTID(7, &calls))
	for i := range produced {
		s.record(TraceEvent{TID: uint32(i), Category: "process"}, "process")
	}
	items := s.push.drainQueued(batch)
	wire := 0
	for _, item := range items {
		if item.Encoded != nil {
			wire++
		}
	}
	if len(items) != batch || wire != batch {
		t.Fatalf("batch holds %d events, %d on the wire, want %d of %d", len(items), wire, batch, batch)
	}
	if left := s.push.len(); left != produced*3/10-batch {
		t.Fatalf("%d events left queued, want %d", left, produced*3/10-batch)
	}
}

// The hook is asked only while the queue holds admitBacklog events or more:
// below that the events wait undecided for the drain, which keeps the cost off
// the ring reader. The queue holding that many makes the hook decide again.
func TestTraceAdmitWaitsForTheBacklog(t *testing.T) {
	var calls atomic.Int64
	s := newTraceEventStore(100, 100, 100)
	s.admitBacklog = 3
	s.setAdmit(admitByTID(10, &calls)) // holds every event back
	for i := range 6 {
		s.record(TraceEvent{TID: uint32(i), Category: "process"}, "process")
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("hook ran %d times for 6 events, want 3 (the ones after the queue held 3)", got)
	}
	items := s.push.drainQueued(0)
	if len(items) != 3 {
		t.Fatalf("queue held %d events, want the first 3 undecided", len(items))
	}
	for i, item := range items {
		if item.Encoded != nil || item.Event.TID != uint32(i) {
			t.Fatalf("item %d = %+v, want event %d undecided", i, item, i)
		}
	}
	if got := len(s.filter("process", 0, 0)); got != 6 {
		t.Fatalf("category ring holds %d events, want all 6", got)
	}

	// Drained: short again, so the next events wait.
	calls.Store(0)
	s.record(TraceEvent{TID: 7, Category: "process"}, "process")
	if calls.Load() != 0 || s.push.len() != 1 {
		t.Fatalf("after the drain: calls=%d queued=%d, want 0 and 1", calls.Load(), s.push.len())
	}
}

// A queue that stays long with a hook that keeps most events holds more to send
// than the drain takes, so the encoding is lost with the events the queue drops.
// After a window that held back under a quarter, the store stops asking for
// traceAdmitPause events and then asks for another window; a hook that holds back
// a quarter or more keeps being asked.
func TestTraceAdmitPausesWhenItHoldsLittleBack(t *testing.T) {
	const n = 2*traceAdmitWindow + traceAdmitPause
	for _, c := range []struct {
		name      string
		heldBelow uint32 // of every 10 TIDs
		calls     int
	}{
		{"keeps all", 0, 2 * traceAdmitWindow},
		{"holds 2 of 10", 2, 2 * traceAdmitWindow},
		{"holds 3 of 10", 3, n},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newTraceEventStore(100, 100, n)
			var calls atomic.Int64
			s.setAdmit(admitByTID(c.heldBelow, &calls))
			for i := range n {
				s.record(TraceEvent{TID: uint32(i), Category: "process"}, "process")
			}
			if got := calls.Load(); got != int64(c.calls) {
				t.Fatalf("hook ran %d times for %d events, want %d", got, n, c.calls)
			}
			if c.heldBelow > 0 {
				return
			}
			var withBytes int
			items := s.push.drainQueued(0)
			for _, item := range items {
				if item.Encoded != nil {
					withBytes++
				}
			}
			if len(items) != n || withBytes != c.calls {
				t.Fatalf("%d events queued, %d of them with bytes, want %d and %d", len(items), withBytes, n, c.calls)
			}
		})
	}
}

// A new hook starts a new window: it is asked at once, whatever the last one
// did.
func TestTraceAdmitNewHookEndsThePause(t *testing.T) {
	s := newTraceEventStore(100, 100, 2*traceAdmitWindow)
	var calls atomic.Int64
	s.setAdmit(admitByTID(0, &calls))
	for i := range traceAdmitWindow + 1 {
		s.record(TraceEvent{TID: uint32(i), Category: "process"}, "process")
	}
	if got := calls.Load(); got != traceAdmitWindow {
		t.Fatalf("hook ran %d times, want the window of %d before the pause", got, traceAdmitWindow)
	}
	s.setAdmit(admitByTID(0, &calls))
	s.record(TraceEvent{TID: 1, Category: "process"}, "process")
	if got := calls.Load(); got != traceAdmitWindow+1 {
		t.Fatalf("a new hook was not asked: %d calls", got)
	}
}

// An event the hook leaves to the drain, as it does before the filter arrives,
// is no decision: it fills no window. The hook here answers nothing for two
// windows of events and then holds back everything; every later event is asked.
func TestTraceAdmitLeftToTheDrainDoesNotFillAWindow(t *testing.T) {
	const undecided, later = 2 * traceAdmitWindow, traceAdmitWindow + traceAdmitPause
	s := newTraceEventStore(100, 100, undecided+later)
	var calls atomic.Int64
	var filtering atomic.Bool
	s.setAdmit(func(TraceEvent, *Program) ([]byte, bool) {
		calls.Add(1)
		return nil, filtering.Load()
	})
	for i := range undecided {
		s.record(TraceEvent{TID: uint32(i), Category: "process"}, "process")
	}
	filtering.Store(true)
	for i := range later {
		s.record(TraceEvent{TID: uint32(i), Category: "process"}, "process")
	}
	if got := calls.Load(); got != undecided+later {
		t.Fatalf("hook ran %d times for %d events, want every one", got, undecided+later)
	}
}

// A pause that a flood of kept events started ends when the queue falls below
// the backlog: the next burst is asked again, whatever it holds back.
func TestTraceAdmitPauseEndsWhenTheQueueIsShort(t *testing.T) {
	const backlog = 3
	s := newTraceEventStore(100, 100, 1<<16)
	s.admitBacklog = backlog
	var calls atomic.Int64
	s.setAdmit(admitByTID(0, &calls))
	for i := range backlog + traceAdmitWindow {
		s.record(TraceEvent{TID: uint32(i), Category: "process"}, "process")
	}
	s.record(TraceEvent{Category: "process"}, "process")
	if got := calls.Load(); got != traceAdmitWindow {
		t.Fatalf("hook ran %d times, want a window of %d and then the pause", got, traceAdmitWindow)
	}
	s.push.drainQueued(0)
	for range backlog + 1 {
		s.record(TraceEvent{Category: "process"}, "process")
	}
	if got := calls.Load(); got != traceAdmitWindow+1 {
		t.Fatalf("hook ran %d times, want the event after the backlog asked again", got)
	}
}

// A window in progress when the queue falls short belongs to the burst that
// ended. The hook keeps 900 events, the queue drains, and the next burst is one
// it holds back entirely: every event of it is asked, because the 124 hold-backs
// that would close the old window must not start a pause.
func TestTraceAdmitShortQueueEndsTheWindow(t *testing.T) {
	const backlog, kept = 3, 900
	s := newTraceEventStore(100, 100, 1<<16)
	s.admitBacklog = backlog
	var calls atomic.Int64
	var holdAll atomic.Bool // not setAdmit: a new hook would reset the window
	s.setAdmit(func(TraceEvent, *Program) ([]byte, bool) {
		calls.Add(1)
		if holdAll.Load() {
			return nil, true
		}
		return []byte("e"), false
	})
	for range backlog + kept {
		s.record(TraceEvent{Category: "process"}, "process")
	}
	if got := calls.Load(); got != kept {
		t.Fatalf("hook ran %d times, want the %d events after the backlog", got, kept)
	}
	s.push.drainQueued(0)
	holdAll.Store(true)
	for range backlog { // a short queue: not asked, and the events refill it
		s.record(TraceEvent{Category: "process"}, "process")
	}
	calls.Store(0)
	for range traceAdmitWindow {
		s.record(TraceEvent{Category: "process"}, "process")
	}
	if got := calls.Load(); got != traceAdmitWindow {
		t.Fatalf("hook ran %d times for %d events of a long queue, want every one", got, traceAdmitWindow)
	}
}

// Only the recorder whose count completes a window closes it. The count of a
// recorder that comes in before the first one has reset the window must not
// close it again: the second close finds no hold-backs and starts a pause.
func TestTraceAdmitOnlyOneRecorderClosesAWindow(t *testing.T) {
	s := newTraceEventStore(100, 100, 100)
	s.admitDecided.Store(traceAdmitWindow) // the last decision of a window, not yet reset
	s.noteDecision(true)
	if got := s.admitPause.Load(); got != 0 {
		t.Fatalf("a window closed twice and started a pause of %d events", got)
	}
}

// Several recorders and a hook that holds back every event: no window ends in a
// pause, so the hook is asked about every event. The race window is a few
// instructions wide, so the test needs a few million events.
func TestTraceAdmitRecordersAskEveryEvent(t *testing.T) {
	if testing.Short() {
		t.Skip("a few million events")
	}
	const recorders, perRecorder = 4, 500_000
	s := newTraceEventStore(10, 10, 10)
	var calls atomic.Int64
	s.setAdmit(func(TraceEvent, *Program) ([]byte, bool) {
		calls.Add(1)
		return nil, true
	})
	var wg sync.WaitGroup
	for range recorders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perRecorder {
				s.record(TraceEvent{Category: "process"}, "process")
			}
		}()
	}
	wg.Wait()
	if got := calls.Load(); got != recorders*perRecorder {
		t.Fatalf("hook ran %d times for %d events, want every one", got, recorders*perRecorder)
	}
}

// Two ring readers record while the telemetry goroutine drains and the stream
// removes the hook: every event is held back once or queued once, and the
// hook decides nothing after setAdmit(nil) returned (run with -race).
func TestTraceAdmitConcurrentReadersAndDrain(t *testing.T) {
	const readers, perReader = 2, 20000
	s := newTraceEventStore(100, 100, 1<<20)
	var calls, held, late atomic.Int64
	var removed atomic.Bool
	s.setAdmit(func(evt TraceEvent, _ *Program) ([]byte, bool) {
		if removed.Load() {
			late.Add(1)
		}
		calls.Add(1)
		if evt.TID%2 == 0 {
			held.Add(1)
			return nil, true
		}
		return []byte{1}, false
	})

	var wg sync.WaitGroup
	for r := range readers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perReader {
				s.record(TraceEvent{TID: uint32(r*perReader + i), Category: "process"}, "process")
			}
		}()
	}
	var encoded, undecided atomic.Int64
	count := func(items []QueuedTraceEvent) {
		for _, item := range items {
			if item.Encoded != nil {
				encoded.Add(1)
			} else {
				undecided.Add(1)
			}
		}
	}
	stop := make(chan struct{})
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for {
			count(s.push.drainQueued(500))
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	for calls.Load() < perReader/2 {
		time.Sleep(time.Millisecond)
	}
	s.setAdmit(nil)
	removed.Store(true)
	wg.Wait()
	close(stop)
	<-drained
	count(s.push.drainQueued(0))

	if late.Load() != 0 {
		t.Fatalf("the hook decided %d events after setAdmit(nil) returned", late.Load())
	}
	if undecided.Load() == 0 {
		t.Fatal("no event was recorded after the hook was removed")
	}
	if got := calls.Load(); got != held.Load()+encoded.Load() {
		t.Fatalf("hook ran %d times, held %d back and %d were queued with bytes", got, held.Load(), encoded.Load())
	}
	if got := held.Load() + encoded.Load() + undecided.Load(); got != readers*perReader {
		t.Fatalf("%d events accounted for, want %d", got, readers*perReader)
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
