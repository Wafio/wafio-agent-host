package agent

import (
	"bytes"
	"maps"
	"testing"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// admitTestEvents: two the test filter holds back (a library read it tags,
// a quiet process it suppresses) and two it keeps (a correlation stage and a
// process start).
func admitTestEvents() (held, kept []wafebpf.TraceEvent) {
	held = []wafebpf.TraceEvent{
		{EventName: "openat", Category: "file", Comm: "app", Filename: "/usr/lib/libc.so.6"},
		{EventName: "execve", Category: "process", Comm: "quiet", Severity: 3},
	}
	kept = []wafebpf.TraceEvent{
		{EventName: "openat", Category: "file", Comm: "php", Filename: "/tmp/x.php"},
		{EventName: "execve", Category: "process", Comm: "curl", Filename: "/usr/bin/curl"},
	}
	return held, kept
}

// With a filter in force the hook holds back what ingest would discard, counts
// it and keeps its rule hit for the batch report, and hands back the bytes of
// what goes on the wire: the same bytes the drain would have encoded.
func TestAdmitTraceDecidesBeforeTheQueue(t *testing.T) {
	msg, digest := forwardTestFilter(t)
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	admit := (&PushClient{}).admitTrace(f)
	held, kept := admitTestEvents()

	before := traceForwardSuppressed.Load() + traceForwardUnstored.Load()
	for i := range held {
		if b, hold := admit(held[i], nil); !hold || b != nil {
			t.Fatalf("held event %d: bytes=%q hold=%v, want held back with no bytes", i, b, hold)
		}
	}
	if got := traceForwardSuppressed.Load() + traceForwardUnstored.Load() - before; got != 2 {
		t.Fatalf("counted %d filtered events, want 2", got)
	}
	for i := range kept {
		b, hold := admit(kept[i], nil)
		if hold || !bytes.Equal(b, forwardEvent(t, kept[i])) {
			t.Fatalf("kept event %d: bytes=%q hold=%v, want the event's JSON and no hold", i, b, hold)
		}
	}
	if got := traceForwardSuppressed.Load() + traceForwardUnstored.Load() - before; got != 2 {
		t.Fatalf("kept events were counted as filtered: %d", got)
	}
	r := f.report()
	if r.Digest != digest || !maps.Equal(r.RuleHits, map[string]int{"tag-lib": 1, "quiet": 1}) {
		t.Fatalf("report %+v, want digest %s and hits tag-lib=1 quiet=1", r, digest)
	}
}

// With no filter in force (HTTP push, no stream filter yet, an unreadable
// filter) the hook leaves every event to the drain: it counts nothing and
// does not encode.
func TestAdmitTraceLeavesEventsWithoutAFilterToTheDrain(t *testing.T) {
	held, kept := admitTestEvents()
	events := append(held, kept...)
	var none *traceForwardFilter
	f := newTraceForwardFilter()
	defer f.close()
	bad := newTraceForwardFilter()
	defer bad.close()
	bad.handle(otherRevisionFilter(t))
	for name, fwd := range map[string]*traceForwardFilter{"nil": none, "no filter yet": f, "other revision": bad} {
		admit := (&PushClient{}).admitTrace(fwd)
		before := traceForwardSuppressed.Load() + traceForwardUnstored.Load()
		for i := range events {
			if b, hold := admit(events[i], nil); b != nil || hold {
				t.Fatalf("%s: event %d bytes=%q hold=%v, want undecided", name, i, b, hold)
			}
		}
		if got := traceForwardSuppressed.Load() + traceForwardUnstored.Load() - before; got != 0 {
			t.Fatalf("%s: counted %d filtered events", name, got)
		}
	}
	if r := f.report(); r.RuleHits != nil {
		t.Fatalf("hits without a filter: %+v", r)
	}
}

// A filter whose ingest code panics on an event: the hook sends that event
// and every later one is left to the drain, which sends it unfiltered, as the
// drain does today.
func TestAdmitTraceFilterPanicSendsEverything(t *testing.T) {
	f := newTraceForwardFilter()
	defer f.close()
	f.mu.Lock()
	f.filter, f.state = &tracefilter.TraceForwardFilter{}, traceForwardActive // zero filter: nil evaluator
	f.mu.Unlock()
	admit := (&PushClient{}).admitTrace(f)
	ev := wafebpf.TraceEvent{EventName: "openat", Category: "file", Comm: "app", Filename: "/usr/lib/x"}
	if b, hold := admit(ev, nil); hold || !bytes.Equal(b, forwardEvent(t, ev)) {
		t.Fatalf("event the filter failed on: bytes=%q hold=%v, want sent", b, hold)
	}
	var st wafebpf.TraceStatus
	fillTraceForwardStatus(&st)
	if st.ForwardFilter != traceForwardInvalid {
		t.Fatalf("status %q, want invalid", st.ForwardFilter)
	}
	if b, hold := admit(ev, nil); b != nil || hold {
		t.Fatalf("after the failure: bytes=%q hold=%v, want undecided", b, hold)
	}
}

// Hits a stream ended without reporting ride in the first report of the next
// stream, once, and add up when several streams end in a row. Events the hook
// held back leave their hits in no batch, so without this a stream that breaks
// loses up to a batch interval of them.
func TestCarryOverLeavesHitsForTheNextStream(t *testing.T) {
	msg, digest := forwardTestFilter(t)
	held, _ := admitTestEvents()
	ended := func(events ...wafebpf.TraceEvent) {
		f := newTraceForwardFilter()
		f.handle(msg)
		admit := (&PushClient{}).admitTrace(f)
		for _, e := range events {
			if _, hold := admit(e, nil); !hold {
				t.Fatalf("setup: %+v was not held back", e)
			}
		}
		f.carryOver()
		f.close()
	}
	ended(held[0], held[0], held[1])
	ended(held[0])

	next := newTraceForwardFilter()
	defer next.close()
	next.handle(msg)
	if !next.drop(forwardEvent(t, held[0])) {
		t.Fatal("setup: the next stream's own event was not held back")
	}
	r := next.report()
	if r.Digest != digest || !maps.Equal(r.RuleHits, map[string]int{"tag-lib": 4, "quiet": 1}) {
		t.Fatalf("first report %+v, want the carried hits and its own: tag-lib=4 quiet=1", r)
	}
	if again := next.report(); again.RuleHits != nil {
		t.Fatalf("carried hits reported twice: %+v", again)
	}

	// A stream that ended with nothing unreported leaves nothing.
	ended()
	if r := next.report(); r.RuleHits != nil {
		t.Fatalf("hits from nowhere: %+v", r)
	}
}

// A report carries at most traceForwardHitMax hits of one rule, as many as
// ingest keeps. The rest waits in the filter for the next report, so a stall
// that piles up hits loses none of them; a stream that ends hands the rest on.
func TestReportCapsEachRuleAndKeepsTheRest(t *testing.T) {
	f := newTraceForwardFilter()
	defer f.close()
	f.mu.Lock()
	f.hits = map[string]int{"big": 2*traceForwardHitMax + 7, "exact": traceForwardHitMax, "small": 3}
	f.mu.Unlock()

	r := f.report()
	if want := map[string]int{"big": traceForwardHitMax, "exact": traceForwardHitMax, "small": 3}; !maps.Equal(r.RuleHits, want) {
		t.Fatalf("first report %v, want %v", r.RuleHits, want)
	}
	r = f.report()
	if want := map[string]int{"big": traceForwardHitMax}; !maps.Equal(r.RuleHits, want) {
		t.Fatalf("second report %v, want %v", r.RuleHits, want)
	}
	f.carryOver() // the stream ends with the last 7 unreported
	next := newTraceForwardFilter()
	defer next.close()
	if r, again := next.report(), next.report(); !maps.Equal(r.RuleHits, map[string]int{"big": 7}) || again.RuleHits != nil {
		t.Fatalf("next stream reported %v then %v, want big=7 once", r.RuleHits, again.RuleHits)
	}
}

// A drained batch takes an event the hook decided as it is, and decides the
// others at the drain. Held-back events at the drain count as filtered and
// still fill the drain for fullBatch; the others are by class.
func TestAddQueuedTraceTakesDecidedEventsAsTheyAre(t *testing.T) {
	msg, _ := forwardTestFilter(t)
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	held, kept := admitTestEvents()

	// The queue stamps its class on the event it keeps whole.
	held[0].QueuedClass = wafebpf.TraceClassNoise
	kept[0].QueuedClass = wafebpf.TraceClassWatched
	decided := forwardEvent(t, kept[1])
	items := []wafebpf.QueuedTraceEvent{
		{Class: wafebpf.TraceClassSignificant, Encoded: decided},
		{Class: wafebpf.TraceClassNoise, Event: held[0]},
		{Class: wafebpf.TraceClassWatched, Event: kept[0]},
	}
	p := &PushPayload{}
	for i := range items {
		if !p.addQueuedTrace(&items[i], f) {
			t.Fatalf("item %d not added", i)
		}
	}
	if len(p.TraceEvents) != 2 || p.traceFiltered != 1 || p.traceUnencoded != 0 {
		t.Fatalf("batch: %d sent, %d filtered, %d unencoded; want 2, 1, 0", len(p.TraceEvents), p.traceFiltered, p.traceUnencoded)
	}
	if &p.TraceEvents[0][0] != &decided[0] {
		t.Fatal("a decided event was encoded again")
	}
	if p.traceByClass != [3]int{1, 1, 0} {
		t.Fatalf("by class %v, want one significant and one watched event", p.traceByClass)
	}
	// 1 filtered + 2 sent: a drain of 3 is not a full batch, a drain of 500 is.
	if p.fullBatch() {
		t.Fatal("3 events make a full batch")
	}
	p.traceFiltered += fastBatchLimit - 3
	if !p.fullBatch() {
		t.Fatal("events held back at the drain do not fill it")
	}

	// Without a stream filter (HTTP push) every undecided event goes.
	q := &PushPayload{}
	for i := 1; i < len(items); i++ {
		q.addQueuedTrace(&items[i], nil)
	}
	if len(q.TraceEvents) != 2 || q.traceFiltered != 0 {
		t.Fatalf("HTTP batch: %d sent, %d filtered, want 2 and 0", len(q.TraceEvents), q.traceFiltered)
	}
}

// BenchmarkAdmitTrace is what the stream's hook costs per event on the ring
// reader: encoding and the filter, with 70 % of the events held back.
func BenchmarkAdmitTrace(b *testing.B) {
	msg, _ := tracefilter.BuildTraceForwardFilter([]tracefilter.DetectionRule{
		{ID: "tag-lib", Enabled: true, Action: tracefilter.RuleActionTag, Conditions: []tracefilter.RuleCondition{{Field: "filename", Op: "starts_with", Value: "/usr/lib/"}}},
	}, forwardTestChains())
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	admit := (&PushClient{}).admitTrace(f)
	held, kept := admitTestEvents()
	mix := []wafebpf.TraceEvent{held[0], held[0], held[0], held[0], held[0], held[0], held[0], kept[0], kept[1], kept[1]}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		admit(mix[i%len(mix)], nil)
	}
}
