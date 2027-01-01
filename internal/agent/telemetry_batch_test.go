package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/telemetrygz"
)

// With a full batch queued, nothing waits for the check of a program.
func TestProgramDeadline(t *testing.T) {
	now := time.Now()
	for queued, want := range map[int]time.Time{0: now.Add(20 * time.Millisecond), 499: now.Add(20 * time.Millisecond), 500: {}, 9000: {}} {
		if got := programDeadline(queued, now); !got.Equal(want) {
			t.Errorf("%d queued: %s, want %s", queued, got, want)
		}
	}
}

// Events with the longest strings leave in batches the control plane takes,
// every one once and oldest first.
func TestFastBatchesStayUnderTheReceiveLimit(t *testing.T) {
	tm := wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil)
	long := "/" + strings.Repeat("<", 5000) + "/shadow"
	for i := range fastBatchLimit {
		tm.RecordEvent(wafebpf.TraceEvent{TID: uint32(i), EventName: "openat", Category: "file",
			Cwd: long, Filename: long, Args: long, Description: long})
	}
	want := tm.QueuedEvents()
	pc := &PushClient{traceMgr: tm}
	next := 0
	for batches := 0; tm.QueuedEvents() > 0; batches++ {
		if batches > want {
			t.Fatal("the queue does not drain")
		}
		p := &PushPayload{}
		pc.collectFastBatch(p, false, nil)
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > telemetryBatchReserve || len(b) > telemetrygz.MaxBatchBytes {
			t.Fatalf("batch %d is %d bytes", batches, len(b))
		}
		if tm.QueuedEvents() > 0 && !p.fullBatch() {
			t.Fatalf("batch %d leaves events queued without reporting a backlog", batches)
		}
		for _, raw := range p.TraceEvents {
			var e wafebpf.TraceEvent
			if err := json.Unmarshal(raw, &e); err != nil {
				t.Fatal(err)
			}
			if e.TID != uint32(next) {
				t.Fatalf("event %d sent in place of %d", e.TID, next)
			}
			next++
			for _, s := range []string{e.Cwd, e.Filename, e.Args, e.Description} {
				if !strings.Contains(s, eventStringCut) || !strings.HasSuffix(s, "/shadow") || len(s) > maxEventString+len(eventStringCut) {
					t.Fatalf("string of %d bytes, want it cut in the middle: %.40q", len(s), s)
				}
			}
		}
	}
	if next != want {
		t.Fatalf("%d of %d events sent", next, want)
	}
}

// The entries of the enforcement log go the same way.
func TestDrainBatchStopsOnBytes(t *testing.T) {
	queue := make([]int, fastBatchLimit)
	for i := range queue {
		queue[i] = i
	}
	drain := func(n int) []int {
		n = min(n, len(queue))
		out := queue[:n]
		queue = queue[n:]
		return out
	}
	var got []int
	cut := drainBatch(drain, func(v *int) int { got = append(got, *v); return batchKindBytes / 40 })
	if !cut || len(got) < 40 || len(got) >= 40+drainChunk || queue[0] != len(got) {
		t.Fatalf("cut=%t drained %d, next queued %v", cut, len(got), queue[:1])
	}
	got = nil
	rest := len(queue)
	if cut := drainBatch(drain, func(v *int) int { got = append(got, *v); return 1 }); cut || len(got) != rest {
		t.Fatalf("cut=%t drained %d of %d small entries", cut, len(got), rest)
	}
}

// A drained batch is never refused by the queue that admitted the drain.
func TestRetentionHoldsTheBatchItAdmitted(t *testing.T) {
	q := newTelemetryRetention(64, 16<<20, time.Minute)
	body := make([]byte, telemetryBatchReserve)
	now := time.Unix(1, 0)
	for i := 0; q.hasCapacity(); i++ {
		if !q.add(fmt.Sprint(i), body, telemetryBatchCounts{events: 1}, now) {
			t.Fatalf("batch %d refused with %d bytes pending", i, q.snapshot().PendingBytes)
		}
	}
}
