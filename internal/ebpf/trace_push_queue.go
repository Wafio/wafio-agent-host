package ebpf

import (
	"slices"
	"sync"
	"sync/atomic"
)

// Trace push queue
//
// Every traced event the agent sends waits here until the telemetry loop
// sends it to the control plane. An agent that holds a forwarding filter
// decides events before it queues them while the queue is long and no pause
// runs (TraceAdmit), so outside a pause an event the filter keeps back never
// takes a slot. The queue is bounded: when the control plane acknowledges
// slower than the host produces events (a burst of file activity on a small
// control plane, or a control plane that is down), it has to drop something.
// Events fall in three classes (TraceClass), dropped in this order:
//
//   noise        observed file/network events below MEDIUM, the class the
//                kernel sheds first for ring headroom (TRACE_NOISE_TYPES)
//                and the one ingest stores only after a later raise;
//   watched      such an openat the kernel never sheds either: a path
//                component in the shed-exemption names (traceKeepBuiltin:
//                the credential, auth and persistence files ingest may
//                raise, plus the filename terms of this host's
//                Kill/Alert/Simulate policies) or a relative write;
//   significant  process, security, MEDIUM+, enforced events and kill
//                outcomes, which ingest always stores.
//
// Within significant, two groups drop after the rest: urgent events (HIGH, or
// with an enforced action), and last of all kills and kill outcomes. Events of
// any class that are the first of their kind lately (TraceMarks) drop after
// significant and before urgent: they are few, and nothing sends them again.
//
// A full queue drops the oldest event of the most droppable group it holds,
// or the new event when that is more droppable than everything queued. So a
// flood of cheap reads cannot push out a read of /etc/pam.d/…, a flood of
// reads of commonly read sensitive files (/etc/passwd, nsswitch.conf) cannot
// push out an exec, a setuid or an enforced event, and a flood of execs or of
// HIGH events cannot push out a kill.

// tracePushQueueCap bounds the push queue (all classes together) by event
// count, not bytes. A queued event takes a 536-byte slot plus its strings, or
// plus its JSON when TraceAdmit decided it (the strings are then not kept):
// 525 bytes for a plain file event and 717 with container fields, both about 50
// more with the path of the program, at most TraceAdmitMaxEncoded (2 KiB). A
// full queue of decided events holds at most 32,768 x (536 B + 2 KiB), about
// 81 MiB. An event queued undecided keeps its strings: a file event with a long
// working directory path takes about 9 KiB, so the count alone lets a full
// queue of them hold about 290 MiB. It also keeps its Program, which the events
// of one program share. The slot buffers grow only while a burst outruns the
// telemetry loop and are released once a class drains empty.
const tracePushQueueCap = 32768

// tracePushInitialCap is the first allocation of each class; a class grows
// by doubling up to the queue's capacity.
const tracePushInitialCap = 64

// tracePushShrinkAbove: a class buffer larger than this is released when the
// class drains empty, so a burst's memory does not stay with the agent.
const tracePushShrinkAbove = 1024

// The queue keeps one ring per class, one for marked events, and two more that
// split the urgent events off the significant class.
const (
	pushRingMarked = int(traceClassCount) + iota // the first of their kind lately
	pushRingUrgent                               // HIGH, or an enforced action
	pushRingKill                                 // kills and kill outcomes
	pushRingCount
)

// pushDropOrder lists the rings from the first dropped to the last.
var pushDropOrder = [pushRingCount]int{int(TraceClassNoise), int(TraceClassWatched), int(TraceClassSignificant), pushRingMarked, pushRingUrgent, pushRingKill}

// pushRing is the ring of an event of class. An urgent event is never noise or
// watched, so only the significant class splits.
func pushRing(class TraceClass, evt *TraceEvent, marked bool) int {
	switch {
	case class != TraceClassSignificant || !traceEventUrgent(evt):
		if marked {
			return pushRingMarked
		}
		return int(class)
	case evt.Action == ActionKill || evt.OutcomeUpdate:
		return pushRingKill
	}
	return pushRingUrgent
}

// pushDropRank is the position of ring in pushDropOrder: lower drops first.
func pushDropRank(ring int) int { return slices.Index(pushDropOrder[:], ring) }

type queuedTraceEvent struct {
	seq     uint64
	evt     TraceEvent
	program *Program
	// encoded: the event's JSON, when TraceAdmit decided it before the push;
	// evt then holds only its class, so the queue keeps the bytes in place of
	// the event's strings.
	encoded []byte
	mark    uint64 // TraceMarks: 0 when not marked
}

// QueuedTraceEvent is one event drained for sending. Encoded, when set, is
// the JSON the TraceAdmit hook made when it decided to send the event: Event
// is then empty and Class says what the queue gave it. Without Encoded the
// caller encodes Event, with what Program answers, and decides.
type QueuedTraceEvent struct {
	Class   TraceClass
	Event   TraceEvent
	Program *Program
	Encoded []byte
	Mark    uint64
}

// traceEventUrgent reports whether evt makes the telemetry loop send at its
// next 250 ms tick instead of with the next one-second batch:
// HIGH and above, enforced events and kill outcomes: what an operator acts
// on. Everything else waits at most a second, so batches carry more events
// and compress better.
func traceEventUrgent(evt *TraceEvent) bool {
	return evt.Severity >= SevHigh || evt.Action != ActionMonitor || evt.OutcomeUpdate
}

// tracePushRing is a growable FIFO of queued events.
type tracePushRing struct {
	buf  []queuedTraceEvent
	head int
	n    int
}

func (r *tracePushRing) push(item queuedTraceEvent, limit int) {
	if r.n == len(r.buf) {
		r.grow(limit)
	}
	r.buf[(r.head+r.n)%len(r.buf)] = item
	r.n++
}

// grow doubles the buffer (at least tracePushInitialCap, at most limit),
// keeping the queued events in order from index 0. The queue pushes into a
// class only while all classes together hold fewer than limit events, so a
// full class holds fewer than limit and the new buffer is always larger.
func (r *tracePushRing) grow(limit int) {
	c := min(max(len(r.buf)*2, tracePushInitialCap), limit)
	buf := make([]queuedTraceEvent, c)
	for i := range r.n {
		buf[i] = r.buf[(r.head+i)%len(r.buf)]
	}
	r.buf, r.head = buf, 0
}

func (r *tracePushRing) front() *queuedTraceEvent { return &r.buf[r.head] }

func (r *tracePushRing) pop() queuedTraceEvent {
	item := r.buf[r.head]
	r.buf[r.head] = queuedTraceEvent{} // release references for the GC
	r.head = (r.head + 1) % len(r.buf)
	r.n--
	if r.n == 0 && len(r.buf) > tracePushShrinkAbove {
		r.buf, r.head = nil, 0 // burst over: grow again on demand
	}
	return item
}

// tracePushQueue is the bounded, destructive FIFO between the trace readers
// and the telemetry loop: at most max events in all classes together.
// Delivery is at most once; drain returns events in the order they were
// pushed, across classes.
type tracePushQueue struct {
	mu    sync.Mutex
	max   int
	seq   uint64
	rings [pushRingCount]tracePushRing
	lost  [traceClassCount]uint64
	// depth is total() for readers that must not take mu: the ring reader
	// asks the queue's depth for every event it records. Written under mu.
	depth atomic.Int64
	// unmark takes back the mark of a dropped event (TraceMarks).
	unmark atomic.Pointer[func(uint64)]
	// keep: the shed-exemption names in force (shedKeepNames of the
	// current policies; traceKeepBuiltin until the first policy sync).
	keep atomic.Pointer[map[string]uint8]
}

func newTracePushQueue(capacity int) *tracePushQueue {
	q := &tracePushQueue{max: max(capacity, 1)}
	builtin := traceKeepBuiltin
	q.keep.Store(&builtin)
	return q
}

// setKeepNames replaces the shed-exemption names (shedKeepNames); nil
// restores the built-in ones. The map is read, never written, afterwards.
func (q *tracePushQueue) setKeepNames(names map[string]uint8) {
	if names == nil {
		names = traceKeepBuiltin
	}
	q.keep.Store(&names)
}

func (q *tracePushQueue) setUnmark(fn func(uint64)) { q.unmark.Store(&fn) }

// classOf is the push-queue class of evt with the names in force.
func (q *tracePushQueue) classOf(evt *TraceEvent) TraceClass {
	return classifyTraceEvent(evt, *q.keep.Load())
}

func (q *tracePushQueue) total() int {
	n := 0
	for i := range q.rings {
		n += q.rings[i].n
	}
	return n
}

// push queues evt. With the queue full it drops the oldest event of the most
// droppable ring queued when that ring is at least as droppable as evt's,
// else evt itself.
func (q *tracePushQueue) push(evt TraceEvent) { q.pushEncoded(evt, nil, nil) }

// pushEncoded is push with the program of the event's process and, when it is
// already made, the event's JSON (nil: not yet). The queue keeps the bytes in
// place of evt and program.
func (q *tracePushQueue) pushEncoded(evt TraceEvent, program *Program, encoded []byte) {
	q.pushMarked(evt, program, encoded, 0)
}

// pushMarked is pushEncoded for an event with a mark (0: none).
func (q *tracePushQueue) pushMarked(evt TraceEvent, program *Program, encoded []byte, mark uint64) {
	class := q.classOf(&evt)
	evt.QueuedClass = class
	ring := pushRing(class, &evt, mark != 0)
	if encoded != nil {
		evt, program = TraceEvent{QueuedClass: class}, nil
	}
	if dropped := q.add(queuedTraceEvent{evt: evt, program: program, encoded: encoded, mark: mark}, ring); dropped != 0 {
		if unmark := q.unmark.Load(); unmark != nil && *unmark != nil {
			(*unmark)(dropped)
		}
	}
}

// add puts item into ring and returns the mark of the event that made room for it, or of
// item itself when there was none.
func (q *tracePushQueue) add(item queuedTraceEvent, ring int) (dropped uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.total() >= q.max {
		for _, victim := range pushDropOrder {
			if q.rings[victim].n == 0 {
				continue
			}
			if pushDropRank(victim) > pushDropRank(ring) {
				q.lost[item.evt.QueuedClass]++
				return item.mark
			}
			old := q.rings[victim].pop()
			q.lost[old.evt.QueuedClass]++
			dropped = old.mark
			break
		}
	}
	q.seq++
	item.seq = q.seq
	q.rings[ring].push(item, q.max)
	q.depth.Store(int64(q.total()))
	return dropped
}

// drain removes and returns at most limit events (limit <= 0: all), oldest
// first across all classes. A later drain never returns an event a previous
// drain already returned. An event TraceAdmit encoded comes back empty: the
// telemetry loop reads the queue through drainQueued.
func (q *tracePushQueue) drain(limit int) []TraceEvent {
	items := q.drainQueued(limit)
	if items == nil {
		return nil
	}
	out := make([]TraceEvent, len(items))
	for i := range items {
		out[i] = items[i].Event
	}
	return out
}

// drainQueued is drain with the bytes TraceAdmit made.
func (q *tracePushQueue) drainQueued(limit int) []QueuedTraceEvent {
	q.mu.Lock()
	defer q.mu.Unlock()
	total := q.total()
	if total == 0 {
		return nil
	}
	if limit <= 0 || limit > total {
		limit = total
	}
	out := make([]QueuedTraceEvent, 0, limit)
	for len(out) < limit {
		var from *tracePushRing
		for i := range q.rings {
			r := &q.rings[i]
			if r.n > 0 && (from == nil || r.front().seq < from.front().seq) {
				from = r
			}
		}
		item := from.pop()
		out = append(out, QueuedTraceEvent{Class: item.evt.QueuedClass, Event: item.evt, Program: item.program, Encoded: item.encoded, Mark: item.mark})
	}
	q.depth.Store(int64(q.total()))
	return out
}

// hasUrgent reports whether a queued event is urgent (traceEventUrgent).
func (q *tracePushQueue) hasUrgent() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.rings[pushRingUrgent].n > 0 || q.rings[pushRingKill].n > 0
}

// len returns the current queue depth, without taking the queue's lock.
func (q *tracePushQueue) len() int { return int(q.depth.Load()) }

// dropped returns the events dropped since start, by class.
func (q *tracePushQueue) dropped() [traceClassCount]uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.lost
}

// QueuedTraceClass is the class the push queue gave evt; the telemetry
// transport uses it to count lost batches by class. An event that never went
// through the queue is significant.
func QueuedTraceClass(evt *TraceEvent) TraceClass { return evt.QueuedClass }
