package agent

import (
	"encoding/json"
	"testing"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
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
