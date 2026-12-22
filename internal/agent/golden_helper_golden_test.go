//go:build linux

package agent

import (
	"encoding/json"
	"io"
	"log"
	"testing"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// goldenTime is the fixed clock of the golden cases.
var goldenTime = time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sentMessages runs fn with a send function and returns what it sent.
func sentMessages(fn func(send func(*agentv1.AgentMessage) error)) []*agentv1.AgentMessage {
	var sent []*agentv1.AgentMessage
	fn(func(m *agentv1.AgentMessage) error {
		sent = append(sent, m)
		return nil
	})
	return sent
}

// ackView is a CommandAck as the control plane reads it.
type ackView struct {
	CommandID string `json:"command_id"`
	Ok        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
}

func viewAck(a *agentv1.CommandAck) ackView {
	return ackView{CommandID: a.GetCommandId(), Ok: a.GetOk(), Error: a.GetError()}
}

func quietTraceManager() *wafebpf.TraceManager {
	return wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, log.New(io.Discard, "", 0))
}

// freshTelemetry gives the test its own retention, send counters and carried
// rule hits, and puts the previous ones back afterwards.
func freshTelemetry(t *testing.T) {
	t.Helper()
	retention := ebpfTelemetryRetention
	failures, padded := ebpfTelemetrySendFailures.Load(), telemetryPaddedBatches.Load()
	suppressed, unstored := traceForwardSuppressed.Load(), traceForwardUnstored.Load()
	ebpfTelemetryRetention = newTelemetryRetention(retention.maxBatches, retention.maxBytes, retention.ttl)
	ebpfTelemetrySendFailures.Store(0)
	telemetryPaddedBatches.Store(0)
	traceForwardCarried.hits = nil
	t.Cleanup(func() {
		ebpfTelemetryRetention = retention
		ebpfTelemetrySendFailures.Store(failures)
		telemetryPaddedBatches.Store(padded)
		traceForwardSuppressed.Store(suppressed)
		traceForwardUnstored.Store(unstored)
		traceForwardCarried.hits = nil
	})
}
