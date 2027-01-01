package agent

import (
	"encoding/json"
	"testing"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// At stop, a batch still waiting for its receipt is sent and the receipt is
// awaited, so it is not lost when the process exits.
func TestFinishEBPFStreamSendsRetainedBatchAndWaitsForReceipt(t *testing.T) {
	old := ebpfTelemetryRetention
	ebpfTelemetryRetention = newTelemetryRetention(64, 16<<20, time.Minute)
	t.Cleanup(func() { ebpfTelemetryRetention = old })

	if !ebpfTelemetryRetention.add("last-kill", []byte(`{"batch_id":"last-kill"}`), telemetryBatchCounts{events: 1}, time.Now()) {
		t.Fatal("add")
	}
	var sent []string
	send := func(m *agentv1.AgentMessage) error {
		var body struct {
			BatchID string `json:"batch_id"`
		}
		if err := json.Unmarshal([]byte(m.GetAck().GetError()), &body); err != nil {
			t.Fatalf("not a telemetry batch: %v", err)
		}
		sent = append(sent, body.BatchID)
		// The control plane's receipt, as the receive loop applies it.
		go ebpfTelemetryRetention.receipt(body.BatchID, true)
		return nil
	}
	start := time.Now()
	finishEBPFStream(send, newTelemetryDemand(), NewPushClient("", "", nil, nil), newTraceForwardFilter(), nil)
	if len(sent) != 1 || sent[0] != "last-kill" {
		t.Fatalf("sent %v, want the retained batch once", sent)
	}
	if took := time.Since(start); took >= ebpfFinalFlushTimeout {
		t.Fatalf("waited %s although the receipt came", took)
	}
	if n := ebpfTelemetryRetention.snapshot().PendingBatches; n != 0 {
		t.Fatalf("%d batches still pending", n)
	}
}

// A last batch with rule hits and no event is sent: events the filter held
// back before they were queued leave only their hits, and the hit counts must
// not lose what the stream held back in its last second.
func TestFinishEBPFStreamSendsRuleHitsOfHeldBackEvents(t *testing.T) {
	old := ebpfTelemetryRetention
	ebpfTelemetryRetention = newTelemetryRetention(64, 16<<20, time.Minute)
	t.Cleanup(func() { ebpfTelemetryRetention = old })

	msg, _ := forwardTestFilter(t)
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	tm := wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil)
	pc := NewPushClient("", "", nil, tm)
	tm.SetTraceAdmit(pc.admitTrace(f))
	if _, hold := pc.admitTrace(f)(wafebpf.TraceEvent{EventName: "execve", Category: "process", Comm: "quiet", Severity: 3}, nil); !hold {
		t.Fatal("setup: the filter holds the quiet process back")
	}

	var reports []*tracefilter.TraceForwardReport
	send := func(m *agentv1.AgentMessage) error {
		var body struct {
			BatchID      string                          `json:"batch_id"`
			TraceEvents  []json.RawMessage               `json:"trace_events"`
			TraceForward *tracefilter.TraceForwardReport `json:"trace_forward"`
		}
		if err := json.Unmarshal([]byte(m.GetAck().GetError()), &body); err != nil {
			t.Fatalf("not a telemetry batch: %v", err)
		}
		if len(body.TraceEvents) != 0 {
			t.Fatalf("batch carries %d trace events, want none", len(body.TraceEvents))
		}
		reports = append(reports, body.TraceForward)
		go ebpfTelemetryRetention.receipt(body.BatchID, true)
		return nil
	}
	finishEBPFStream(send, newTelemetryDemand(), pc, f, tm)
	if len(reports) != 1 || reports[0] == nil || reports[0].RuleHits["quiet"] != 1 {
		t.Fatalf("reports %+v, want one batch with the hit of rule quiet", reports)
	}
}
