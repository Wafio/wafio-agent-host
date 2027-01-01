package agent

import (
	"crypto/rand"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

var ebpfTelemetrySendFailures atomic.Uint64

var ebpfTelemetryRetention = newTelemetryRetention(64, 16<<20, time.Minute)

// ebpfTelemetryBatchesPerTick caps the batches one 250 ms tick sends while a
// burst keeps them full: 4 × 500 trace events per tick, ±8,000 events/s. With
// a forwarding filter in force and a long queue, the events it holds back never
// enter the trace queue (admitTrace), so only events that go on the wire count.
const ebpfTelemetryBatchesPerTick = 4

// ebpfTelemetryBatchInterval is how long the telemetry loop collects events
// into one batch. One batch a second instead of four carries
// four times the events, which gzip shrinks ±6.7× instead of ±3.6× (25 vs 5
// trace events, measured on the demo host), and costs the control plane one
// ingest instead of four.
const ebpfTelemetryBatchInterval = time.Second

// ebpfTelemetryBatchDue reports whether the 250 ms tick at now sends: the
// interval since the last batch passed, the last batch was full (backlog),
// a full batch already waits in the firewall or trace queue (full: the
// firewall queue holds 4,096 events, so a drop flood must not wait a second),
// or something urgent waits (TraceManager.TelemetryUrgent: HIGH+ or enforced
// trace events, kill outcomes, enforcement entries).
func ebpfTelemetryBatchDue(now, lastBatch time.Time, backlog, urgent, full bool) bool {
	return backlog || urgent || full || now.Sub(lastBatch) >= ebpfTelemetryBatchInterval
}

// sendEBPFTelemetry marshals a PushPayload as JSON and sends it as a
// CommandAck with command_id="ebpf:telemetry:v2". The Error field carries the
// JSON data (repurposed as a byte carrier: the name is misleading but the
// wire encoding is identical to any other string field). demand (nil: none)
// says whether the stream's control plane takes gzip payloads.
func sendEBPFTelemetry(send func(*agentv1.AgentMessage) error, demand *telemetryDemand, payload *PushPayload) {
	payload.TelemetrySendFailures = ebpfTelemetrySendFailures.Load()
	payload.TelemetryDelivery = ebpfTelemetryRetention.snapshot()
	payload.TelemetryDelivery.Compression = "none"
	if demand.gzip() {
		payload.TelemetryDelivery.Compression = "gzip"
		payload.TelemetryDelivery.PaddedBatches = telemetryPaddedBatches.Load()
	}
	payload.BatchID = rand.Text()
	counts := telemetryBatchCounts{
		events: len(payload.Events) + len(payload.TraceEvents) + len(payload.Enforcement),
		trace:  payload.traceByClass,
		marks:  payload.marks,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		ebpfTelemetrySendFailures.Add(1)
		ebpfTelemetryRetention.discard(counts)
		return
	}
	if !ebpfTelemetryRetention.add(payload.BatchID, body, counts, time.Now()) {
		log.Printf("[ebpf-grpc] telemetry retention full; discarded batch events=%d", len(payload.Events)+len(payload.TraceEvents)+len(payload.Enforcement))
	}
	flushEBPFTelemetry(send, demand)
}

// flushEBPFTelemetry sends the next retained batch that is due; false: none was.
func flushEBPFTelemetry(send func(*agentv1.AgentMessage) error, demand *telemetryDemand) bool {
	batch := ebpfTelemetryRetention.next(time.Now())
	if batch == nil {
		return false
	}
	if err := send(&agentv1.AgentMessage{Kind: &agentv1.AgentMessage_Ack{Ack: telemetryAck(batch.body, demand.gzip())}}); err != nil {
		ebpfTelemetrySendFailures.Add(1)
		log.Printf("[ebpf-grpc] telemetry send failed; retained for bounded retry: %v", err)
	}
	return true
}

// ebpfFinalFlushTimeout bounds finishEBPFStream.
const ebpfFinalFlushTimeout = 3 * time.Second

// finishEBPFStream runs when the agent stops on a connected stream: the events
// and enforcement entries still queued go in a last batch, every retained
// batch is sent, and their receipts are awaited (at most
// ebpfFinalFlushTimeout), so a kill just before a restart still reaches the
// control plane. Kill entries waiting for their outcome go as they are.
func finishEBPFStream(send func(*agentv1.AgentMessage) error, demand *telemetryDemand, pc *PushClient,
	forward *traceForwardFilter, tMgr *wafebpf.TraceManager) {
	deadline := time.Now().Add(ebpfFinalFlushTimeout)
	if tMgr != nil {
		tMgr.ReleaseOutcomeHold()
		// No decision runs after this, so the last report holds every hit it can.
		tMgr.SetTraceAdmit(nil)
	}
	for n := 0; n < ebpfTelemetryBatchesPerTick && ebpfTelemetryRetention.hasCapacity(); n++ {
		payload := &PushPayload{}
		pc.collectFastBatch(payload, false, forward)
		if len(payload.Events) == 0 && len(payload.TraceEvents) == 0 && len(payload.Enforcement) == 0 && !payload.hasTraceForwardHits() {
			break
		}
		sendEBPFTelemetry(send, demand, payload)
		if !payload.fullBatch() {
			break
		}
	}
	start := time.Now()
	for {
		for flushEBPFTelemetry(send, demand) {
		}
		pending := ebpfTelemetryRetention.snapshot().PendingBatches
		if pending == 0 {
			log.Printf("[ebpf-grpc] stopping: last telemetry confirmed after %s", time.Since(start).Round(time.Millisecond))
			return
		}
		if !time.Now().Before(deadline) {
			log.Printf("[ebpf-grpc] stopping: %d telemetry batches unconfirmed after %s", pending, ebpfFinalFlushTimeout)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// reportHostSecurityDataStatus checks which security-data files the host agent
// has installed and sends a CommandAck{command_id:"secdata:status"} to the
// control plane. Only the components relevant to the host/eBPF agent are
// checked (geoip-country); WAF-only components (crs, firehol, ja3, ua) are
// excluded to avoid misleading "missing" entries in the dashboard.
func reportHostSecurityDataStatus(send func(*agentv1.AgentMessage) error) {
	ebpfGRPCMu.Lock()
	dir := ebpfGRPCSecDataDir
	compPaths := ebpfComponentPaths
	ebpfGRPCMu.Unlock()
	if dir == "" {
		dir = "/etc/wafio/security-data"
	}

	// Default path: the layout the control plane recommends.
	checks := map[string]string{
		"geoip-country": filepath.Join(dir, "geoip", "country.mmdb"),
	}
	// Override with explicit configured paths (same pattern as WAF agent).
	for comp, path := range compPaths {
		if path != "" {
			checks[comp] = path
		}
	}

	status := make(map[string]agentcore.AgentComponentInfo, len(checks))
	for comp, path := range checks {
		absPath, _ := filepath.Abs(path)
		if absPath == "" {
			absPath = path
		}
		info := agentcore.AgentComponentInfo{Path: absPath}
		if fi, err := os.Stat(path); err == nil {
			info.Exists = true
			info.SizeBytes = fi.Size()
			info.ModifiedAt = fi.ModTime().UTC().Format(time.RFC3339)
		}
		status[comp] = info
	}

	payload, err := json.Marshal(status)
	if err != nil {
		return
	}
	_ = send(&agentv1.AgentMessage{
		Kind: &agentv1.AgentMessage_Ack{Ack: &agentv1.CommandAck{
			CommandId: "secdata:status",
			Ok:        true,
			Error:     string(payload),
		}},
	})
}
