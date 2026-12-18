//go:build linux

package agent

import (
	"bytes"
	"strings"
	"testing"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// The queue is bounded by events, so it keeps no more than
// wafebpf.TraceAdmitMaxEncoded bytes of JSON for one: an exec event whose
// arguments are control bytes encodes to six times their length, and queues
// undecided. The drain decides it again and sends it once, and nothing is
// counted as held back.
func TestAdmitTraceLongJSONGoesOutOnceFromTheDrain(t *testing.T) {
	msg, _ := forwardTestFilter(t)
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	tm := wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil)
	pc := NewPushClient("", "", nil, tm)
	tm.SetTraceAdmit(pc.admitTrace(f))

	held, kept := admitTestEvents()
	for i := range admitTestBacklog {
		e := held[0]
		e.TID = uint32(i)
		tm.RecordEvent(e) // queued undecided: the queue is short
	}
	long, plain := kept[1], kept[1]
	long.TID, plain.TID = 9000, 9001
	long.Args = strings.Repeat("\x01", 1024)
	if n := len(forwardEvent(t, long)); n <= wafebpf.TraceAdmitMaxEncoded {
		t.Fatalf("setup: the event encodes to %d bytes, want more than %d", n, wafebpf.TraceAdmitMaxEncoded)
	}
	if n := len(forwardEvent(t, plain)); n > wafebpf.TraceAdmitMaxEncoded {
		t.Fatalf("setup: the plain event encodes to %d bytes", n)
	}
	tm.RecordEvent(long)
	tm.RecordEvent(plain)

	items := tm.DrainTraceBatch(0)
	if len(items) != admitTestBacklog+2 {
		t.Fatalf("drained %d events, want %d", len(items), admitTestBacklog+2)
	}
	longItem, plainItem := items[admitTestBacklog], items[admitTestBacklog+1]
	if longItem.Encoded != nil || longItem.Event.TID != 9000 {
		t.Fatalf("long event: %+v, want it queued undecided", longItem)
	}
	if plainItem.Encoded == nil {
		t.Fatal("plain event was not decided at admit")
	}

	before := traceForwardSuppressed.Load() + traceForwardUnstored.Load()
	p := &PushPayload{}
	if !p.addQueuedTrace(&longItem, f) {
		t.Fatal("long event not added")
	}
	if len(p.TraceEvents) != 1 || p.traceFiltered != 0 || !bytes.Contains(p.TraceEvents[0], []byte(`"tid":9000`)) {
		t.Fatalf("batch: %d sent, %d filtered, want the long event sent once", len(p.TraceEvents), p.traceFiltered)
	}
	if got := traceForwardSuppressed.Load() + traceForwardUnstored.Load() - before; got != 0 {
		t.Fatalf("the drain counted %d filtered events", got)
	}
	if r := f.report(); r.RuleHits != nil {
		t.Fatalf("hits for a sent event: %+v", r.RuleHits)
	}
}
