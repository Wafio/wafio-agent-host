package ebpf

import (
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Trace event store (shared by the ring readers)
//
// Every event the trace ring readers decode lands in three places: the
// newest-N query ring, a per-category ring (so file events cannot drown out
// process/network/security ones) and the destructive push queue, unless the
// agent's TraceAdmit hook holds the event back from the queue. The reader
// goroutine is the bottleneck of the shared trace ring: when it falls
// behind, the kernel drops events (trace_stats[0]). The rings are allocated
// once, so a busy reader never copies events.

// eventRing is a bounded, non-destructive ring of the newest events. Each
// pushed element gets the next sequence number, starting at 1, so a reader
// can keep a cursor (the last number it saw) instead of removing elements.
type eventRing[T any] struct {
	buf  []T // len == capacity
	head int // index of the oldest element
	n    int
	seq  uint64 // sequence number of the newest element; 0 before the first push
}

func newEventRing[T any](capacity int) *eventRing[T] {
	if capacity < 1 {
		capacity = 1
	}
	return &eventRing[T]{buf: make([]T, capacity)}
}

// push adds v, overwriting the oldest element when full.
func (r *eventRing[T]) push(v T) {
	c := len(r.buf)
	r.seq++
	if r.n == c {
		r.buf[r.head] = v
		r.head = (r.head + 1) % c
		return
	}
	r.buf[(r.head+r.n)%c] = v
	r.n++
}

// len is the number of stored elements.
func (r *eventRing[T]) len() int { return r.n }

// end is the cursor that reads only elements pushed from now on.
func (r *eventRing[T]) end() uint64 { return r.seq }

// since returns up to limit (<= 0: all) elements pushed after cursor, oldest
// first, and the cursor to pass next time. skipped counts the elements after
// cursor that the ring overwrote before they were read.
func (r *eventRing[T]) since(cursor uint64, limit int) (out []T, next, skipped uint64) {
	oldest := r.seq - uint64(r.n) + 1 // sequence number of buf[head]
	if cursor+1 < oldest {
		skipped = oldest - 1 - cursor
		cursor = oldest - 1
	}
	if cursor >= r.seq {
		return nil, cursor, skipped
	}
	k := int(r.seq - cursor) // at most n, the cursor being clamped above
	if limit > 0 {
		k = min(k, limit)
	}
	out = make([]T, k)
	c := len(r.buf)
	first := int(cursor + 1 - oldest)
	for i := range out {
		out[i] = r.buf[(r.head+first+i)%c]
	}
	return out, cursor + uint64(k), skipped
}

// newestFirst calls fn from the newest element to the oldest until fn
// returns false.
func (r *eventRing[T]) newestFirst(fn func(*T) bool) {
	c := len(r.buf)
	for i := r.n - 1; i >= 0; i-- {
		if !fn(&r.buf[(r.head+i)%c]) {
			return
		}
	}
}

// traceCategories are the per-category rings FilterRecentEvents serves.
var traceCategories = [...]string{"process", "file", "network", "security"}

// TraceAdmit decides an event before it takes a push queue slot. hold true:
// the agent will not send the event (the query rings still get it). Otherwise
// encoded is the JSON to send, or nil when the hook leaves the decision to
// the drain, as it does when the agent holds no forwarding filter or cannot
// tell yet which container the event belongs to. The store treats JSON longer
// than TraceAdmitMaxEncoded as nil. It runs on the goroutine that records the
// event, outside the store's lock, and only while the queue holds
// traceAdmitBacklog events or more and no pause runs. program is the program of
// the event's process, nil when there is none to tell of.
type TraceAdmit func(evt TraceEvent, program *Program) (encoded []byte, hold bool)

// TraceAdmitMaxEncoded is the longest JSON the push queue keeps for an event
// the hook decided to send. The queue is bounded by events, not bytes, and
// the JSON of an event grows with strings its user controls: encoding/json
// writes each <, > and & as 6 bytes, and so a control byte or an invalid
// UTF-8 byte. A longer event queues undecided, as with no hook: the drain
// encodes it for a moment and decides it again, which for an event the hook
// kept is a send. 2 KiB holds a plain exec event with its full 1 KiB of
// arguments.
const TraceAdmitMaxEncoded = 2 << 10

// traceAdmitBacklog is the queue depth from which the store asks the
// TraceAdmit hook: one telemetry batch, the fastBatchLimit of the agent
// package. The hook costs the ring reader about 1.5 µs and 1.5 KB of garbage an
// event (TestTraceRingBurstLoad), so below this depth the events wait for the
// drain, which decides them on the telemetry goroutine, and the reader keeps
// its time.
const traceAdmitBacklog = 500

// The hook is worth its cost while it holds events back. A queue that stays long
// with the filter keeping nearly everything overflows, and drops most of what the
// hook encoded. After a window of decisions that held back under 1 event in
// traceAdmitMinHeld, the next traceAdmitPause events queue undecided. The pause
// and the window in progress end when the queue falls below traceAdmitBacklog.
const (
	traceAdmitWindow  = 1024
	traceAdmitMinHeld = 4
	traceAdmitPause   = 16 * traceAdmitWindow
)

// TraceMarks are the agent's say in which events a full queue keeps: the first of their kind
// lately. Mark gives such an event a number (0: not one). The number goes with the event through
// the queue (QueuedTraceEvent.Mark), and Unmark takes it back when the event is dropped.
type TraceMarks struct {
	Mark   func(evt TraceEvent, program *Program) uint64
	Unmark func(mark uint64)
}

// traceEventStore holds the query rings and the push queue.
type traceEventStore struct {
	mu     sync.Mutex
	recent *eventRing[TraceEvent]
	cat    map[string]*eventRing[TraceEvent]
	push   *tracePushQueue
	mark   atomic.Pointer[func(TraceEvent, *Program) uint64]

	// admit is the TraceAdmit hook; a decision holds admitMu for reading, so
	// setAdmit returns only when no call of the old hook is still running.
	// The hook is asked only while the queue holds admitBacklog events or
	// more (0: always).
	admitMu      sync.RWMutex
	admit        TraceAdmit
	admitBacklog int

	// Decisions and hold-backs of the window in progress, and the events left
	// to queue undecided. With several readers the counts are approximate.
	admitDecided, admitHeld, admitPause atomic.Int64
}

func newTraceEventStore(recent, perCategory, pushCap int) *traceEventStore {
	s := &traceEventStore{
		recent: newEventRing[TraceEvent](recent),
		cat:    make(map[string]*eventRing[TraceEvent], len(traceCategories)),
		push:   newTracePushQueue(pushCap),
	}
	for _, c := range traceCategories {
		s.cat[c] = newEventRing[TraceEvent](perCategory)
	}
	return s
}

// setMarks sets the marker. It stays between streams, so that what waits for one is kept too.
func (s *traceEventStore) setMarks(m TraceMarks) {
	s.mark.Store(&m.Mark)
	s.push.setUnmark(m.Unmark)
}

// markQueued marks evt on its way into a long queue. A short queue drops nothing, and its
// events are marked when a batch takes them.
func (s *traceEventStore) markQueued(evt TraceEvent, program *Program) uint64 {
	mark := s.mark.Load()
	if mark == nil || *mark == nil || s.push.len() < s.admitBacklog {
		return 0
	}
	return (*mark)(evt, program)
}

// setAdmit sets the hook (nil: none) and waits for a decision in flight. A new
// hook starts a new window.
func (s *traceEventStore) setAdmit(fn TraceAdmit) {
	s.admitMu.Lock()
	s.admit = fn
	s.admitDecided.Store(0)
	s.admitHeld.Store(0)
	s.admitPause.Store(0)
	s.admitMu.Unlock()
}

// decide asks the hook about evt. It leaves the decision to the drain with no
// hook, while the queue is short, in a pause after a window that held back
// little, and for JSON over TraceAdmitMaxEncoded.
func (s *traceEventStore) decide(evt TraceEvent, program *Program) (encoded []byte, hold bool) {
	s.admitMu.RLock()
	defer s.admitMu.RUnlock()
	if s.admit == nil {
		return nil, false
	}
	if s.admitBacklog > 0 && s.push.len() < s.admitBacklog {
		// The drain keeps up, so the burst that started a pause or a window is
		// over. Load first: the idle path writes nothing.
		if s.admitPause.Load() != 0 || s.admitDecided.Load() != 0 {
			s.admitPause.Store(0)
			s.admitDecided.Store(0)
			s.admitHeld.Store(0)
		}
		return nil, false
	}
	if s.admitPause.Load() > 0 {
		s.admitPause.Add(-1)
		return nil, false
	}
	encoded, hold = s.admit(evt, program)
	// (nil, false) leaves the event to the drain: no decision to count.
	if hold || encoded != nil {
		s.noteDecision(hold)
	}
	if len(encoded) > TraceAdmitMaxEncoded {
		return nil, hold
	}
	return encoded, hold
}

// noteDecision counts a decision of the hook and, at the end of a window that
// held back too few events, starts the pause. Only the recorder whose count
// completes the window closes it.
func (s *traceEventStore) noteDecision(hold bool) {
	if hold {
		s.admitHeld.Add(1)
	}
	if s.admitDecided.Add(1) != traceAdmitWindow {
		return
	}
	// Take the hold-backs before the count resets: a recorder that decides in
	// between cannot close a window, and its hold-backs go to the next one.
	held := s.admitHeld.Swap(0)
	s.admitDecided.Store(0)
	if held*traceAdmitMinHeld < traceAdmitWindow {
		s.admitPause.Store(traceAdmitPause)
	}
}

// record stores evt in the recent ring, the push queue unless the admit hook
// holds it back and, when category is one of traceCategories, that
// category's ring.
func (s *traceEventStore) record(evt TraceEvent, category string) {
	s.recordProgram(evt, category, nil)
}

// recordProgram is record for an event of a process whose program is known. Only
// the push queue keeps the program, for the event it sends.
func (s *traceEventStore) recordProgram(evt TraceEvent, category string, program *Program) {
	_, pending := program.Answer()
	mark := s.markQueued(evt, program) // before the hook, which sends what was marked
	var encoded []byte
	var hold bool
	if !pending { // else the drain decides, also when the answer has come since: it may change the mark
		encoded, hold = s.decide(evt, program)
	}
	s.mu.Lock()
	s.recent.push(evt)
	if r := s.cat[category]; r != nil {
		r.push(evt)
	}
	s.mu.Unlock()
	if !hold {
		s.push.pushMarked(evt, program, encoded, mark)
	}
}

// filter returns up to limit events (limit <= 0: all) of at least
// minSeverity, oldest first, from the category's ring or, for any other
// category value, from the recent ring.
func (s *traceEventStore) filter(category string, minSeverity uint32, limit int) []TraceEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.recent
	if r := s.cat[category]; r != nil {
		src = r
	}
	var result []TraceEvent
	src.newestFirst(func(e *TraceEvent) bool {
		if e.Severity < minSeverity {
			return true
		}
		result = append(result, *e)
		return limit <= 0 || len(result) < limit
	})
	for i, j := 0, len(result)-1; i < j; i, j = i+1, j-1 {
		result[i], result[j] = result[j], result[i]
	}
	return result
}

// end is the cursor that reads only events recorded from now on.
func (s *traceEventStore) end() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recent.end()
}

// since returns up to limit events recorded after cursor, oldest first,
// from the recent ring (see eventRing.since).
func (s *traceEventStore) since(cursor uint64, limit int) ([]TraceEvent, uint64, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recent.since(cursor, limit)
}

// breakdown counts the recent ring by severity name and category.
func (s *traceEventStore) breakdown(bySeverity, byCategory map[string]uint64) (used int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recent.newestFirst(func(e *TraceEvent) bool {
		bySeverity[e.SeverityName]++
		for _, c := range splitCategory(e.Category) {
			byCategory[c]++
		}
		return true
	})
	return s.recent.len()
}

// traceEventCategory is the store category of an event type ("" = none).
func traceEventCategory(eventType uint32) string {
	info := TraceEventTypes[eventType]
	switch {
	case info.Category&CatProcess != 0:
		return "process"
	case info.Category&CatFile != 0:
		return "file"
	case info.Category&CatNetwork != 0:
		return "network"
	case info.Category&CatSecurity != 0:
		return "security"
	}
	return ""
}

// decodeTraceRecord turns one ring record into the user-facing event: the
// per-event work of the trace ring readers before policy evaluation.
func decodeTraceRecord(sample []byte, bootOffset time.Duration, eventPrefix string) (TraceEvent, error) {
	raw, err := ParseRawTraceEvent(sample)
	if err != nil {
		return TraceEvent{}, err
	}
	evt := raw.ToTraceEvent(bootOffset)
	evt.EventID = traceEventID(eventPrefix, raw.TimestampNs, raw.TID, raw.EventType)
	return evt, nil
}

// traceEventID is "<prefix>:<timestamp_ns>:<tid>:<event_type>".
func traceEventID(prefix string, ts uint64, tid, eventType uint32) string {
	b := make([]byte, 0, len(prefix)+40)
	b = append(b, prefix...)
	b = append(b, ':')
	b = strconv.AppendUint(b, ts, 10)
	b = append(b, ':')
	b = strconv.AppendUint(b, uint64(tid), 10)
	b = append(b, ':')
	b = strconv.AppendUint(b, uint64(eventType), 10)
	return string(b)
}
func splitCategory(cat string) []string {
	if cat == "" {
		return nil
	}
	parts := make([]string, 0, 2)
	start := 0
	for i := 0; i < len(cat); i++ {
		if cat[i] == ',' {
			parts = append(parts, cat[start:i])
			start = i + 1
		}
	}
	parts = append(parts, cat[start:])
	return parts
}
