//go:build linux

package agent

import (
	"errors"
	"testing"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type retentionOp struct {
	Op       string `json:"op"`
	AtMs     int64  `json:"at_ms"`
	ID       string `json:"id,omitempty"`
	Bytes    int    `json:"bytes,omitempty"`
	Events   int    `json:"events,omitempty"`
	Trace    [3]int `json:"trace_by_class,omitzero"`
	Accepted bool   `json:"process_accepted,omitempty"`
}

type retentionInput struct {
	MaxBatches int           `json:"max_batches"`
	MaxBytes   int           `json:"max_bytes"`
	TTLMs      int64         `json:"ttl_ms"`
	Ops        []retentionOp `json:"ops"`
}

type retentionState struct {
	Added       *bool             `json:"added,omitempty"`
	Sent        *string           `json:"sent,omitempty"`
	HasCapacity *bool             `json:"has_capacity,omitempty"`
	Delivery    telemetryDelivery `json:"delivery"`
	TraceLost   [3]int            `json:"trace_lost"`
}

func runRetention(t *testing.T, in retentionInput) []retentionState {
	t.Helper()
	q := newTelemetryRetention(in.MaxBatches, in.MaxBytes, time.Duration(in.TTLMs)*time.Millisecond)
	var lost [3]int
	q.setTraceLoss(func(byClass [3]int) {
		for i, n := range byClass {
			lost[i] += n
		}
	})
	var states []retentionState
	for _, o := range in.Ops {
		now := goldenTime.Add(time.Duration(o.AtMs) * time.Millisecond)
		counts := telemetryBatchCounts{events: o.Events, trace: o.Trace}
		var s retentionState
		switch o.Op {
		case "add":
			s.Added = ptr(q.add(o.ID, make([]byte, o.Bytes), counts, now))
		case "discard":
			q.discard(counts)
		case "next":
			s.Sent = ptr("")
			if b := q.next(now); b != nil {
				s.Sent = ptr(b.id)
			}
		case "receipt":
			q.receipt(o.ID, o.Accepted)
		case "has_capacity":
			s.HasCapacity = ptr(q.hasCapacity())
		default:
			t.Fatalf("unknown op %q", o.Op)
		}
		s.Delivery, s.TraceLost = q.snapshot(), lost
		states = append(states, s)
	}
	return states
}

func add(atMs int64, id string, size, events int) retentionOp {
	return retentionOp{Op: "add", AtMs: atMs, ID: id, Bytes: size, Events: events}
}

func next(atMs int64) retentionOp { return retentionOp{Op: "next", AtMs: atMs} }

func receipt(id string, accepted bool) retentionOp {
	return retentionOp{Op: "receipt", ID: id, Accepted: accepted}
}

func TestGoldenRetention(t *testing.T) {
	const mib = 1 << 20
	traced := add(0, "a", 10, 4)
	traced.Trace = [3]int{1, 2, 1}
	capacity := retentionOp{Op: "has_capacity"}
	small := func(ops ...retentionOp) retentionInput {
		return retentionInput{MaxBatches: 2, MaxBytes: 100, TTLMs: 60_000, Ops: ops}
	}
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   retentionInput
	}{
		{"a receipt frees the batch", small(add(0, "a", 10, 1), next(0), next(1), receipt("a", true), next(2000))},
		{"only an accepted receipt of a known batch counts", small(add(0, "a", 10, 1), receipt("a", false), receipt("b", true))},
		{"sent again after two seconds without a receipt", small(add(0, "a", 10, 1), next(0), next(1999), next(2000), next(4000))},
		{"the oldest due batch goes first", small(add(0, "a", 10, 1), add(0, "b", 10, 1), next(0), next(1), next(2), next(2001))},
		{"a full queue drops the new batch", small(add(0, "a", 10, 1), add(0, "b", 10, 2), add(0, "c", 10, 3), next(0))},
		{"the byte cap is inclusive", small(add(0, "a", 60, 1), add(0, "b", 41, 2), add(0, "b", 40, 2))},
		{"a batch expires and its trace events are lost", small(traced, next(59_999), next(60_000))},
		{"a batch that cannot be encoded is a loss", small(retentionOp{Op: "discard", Events: 3, Trace: [3]int{0, 0, 3}})},
		{"capacity keeps one MiB free", retentionInput{MaxBatches: 64, MaxBytes: 16 * mib, TTLMs: 60_000, Ops: []retentionOp{
			capacity, add(0, "a", 15*mib-1, 1), capacity, add(0, "b", 1, 1), capacity,
		}}},
		{"capacity ends at the batch limit", small(add(0, "a", 1, 1), add(0, "b", 1, 1), capacity)},
	} {
		gc := golden.Case{Name: c.name, Input: c.in, Expected: runRetention(t, c.in)}
		if c.name == "capacity keeps one MiB free" {
			rust, full := runRetention(t, c.in), false
			rust[2].HasCapacity = &full
			gc.Differs = &golden.Difference{
				Reason: "The Rust agent keeps 6 MiB free, more than a batch of cut strings can take, " +
					"so a drained batch is not refused for its size.",
				Expected: rust,
			}
		}
		cases = append(cases, gc)
	}
	golden.Check(t, "control", "retention", cases)
}

type downstream struct {
	CommandID  string `json:"command_id"`
	BundleJSON string `json:"bundle_json"`
	ApplyError string `json:"apply_error,omitempty"`
	AckFails   bool   `json:"ack_send_fails,omitempty"`
}

type downstreamResult struct {
	Ack             *ackView `json:"ack,omitempty"`
	Applied         bool     `json:"applied"`
	EndsStream      bool     `json:"ends_stream"`
	Kick            bool     `json:"kick"`
	PendingBatches  int      `json:"pending_batches"`
	ProcessAccepted uint64   `json:"process_accepted_batches"`
}

func runDownstream(t *testing.T, messages []downstream) []downstreamResult {
	t.Helper()
	freshTelemetry(t)
	for _, id := range []string{"batch-1", "batch-2"} {
		ebpfTelemetryRetention.add(id, []byte("{}"), telemetryBatchCounts{events: 1}, time.Now())
	}
	demand := newTelemetryDemand()
	forward := newTraceForwardFilter()
	defer forward.close()
	var results []downstreamResult
	for _, m := range messages {
		var r downstreamResult
		apply := func(*agentv1.BundleUpdate) error {
			r.Applied = true
			if m.ApplyError != "" {
				return errors.New(m.ApplyError)
			}
			return nil
		}
		send := func(out *agentv1.AgentMessage) error {
			r.Ack = ptr(viewAck(out.GetAck()))
			if m.AckFails {
				return errors.New("stream closed")
			}
			return nil
		}
		err := dispatchHostBundle(&agentv1.BundleUpdate{CommandId: m.CommandID, BundleJson: []byte(m.BundleJSON)},
			demand, forward, apply, send)
		r.EndsStream = err != nil
		select {
		case <-demand.kick:
			r.Kick = true
		default:
		}
		s := ebpfTelemetryRetention.snapshot()
		r.PendingBatches, r.ProcessAccepted = s.PendingBatches, s.ProcessAccepted
		results = append(results, r)
	}
	return results
}

func TestGoldenDownstreamMessages(t *testing.T) {
	const receiptID = "ebpf:telemetry:receipt"
	var cases []golden.Case
	for _, c := range []struct {
		name     string
		messages []downstream
	}{
		{"receipts retire batches and are not acked", []downstream{
			{CommandID: receiptID, BundleJSON: `{"batch_id":"batch-2","process_accepted":true}`},
			{CommandID: receiptID, BundleJSON: `{"batch_id":"batch-1","process_accepted":false}`},
			{CommandID: receiptID, BundleJSON: `{"batch_id":"batch-1"}`},
			{CommandID: receiptID, BundleJSON: `{"batch_id":"other","process_accepted":true}`},
			{CommandID: receiptID, BundleJSON: `{"batch_id":"batch-1","process_accepted":"yes"}`},
			{CommandID: receiptID, BundleJSON: `{"batch_id":"batch-1","process_accepted":true}`},
		}},
		{"stream commands are not acked", []downstream{
			{CommandID: telemetryDemandCommandID, BundleJSON: `{"status_on_demand":true}`},
			{CommandID: tracefilter.TraceForwardFilterCommandID, BundleJSON: `{}`},
			{CommandID: tracefilter.CorrelationEnforcementCommandID, BundleJSON: `{}`},
		}},
		{"a bundle is applied and acked", []downstream{
			{CommandID: "bundle-7", BundleJSON: `{"ebpf_state":{}}`},
			{CommandID: "bundle-8", BundleJSON: `{"ebpf_state":{}}`, ApplyError: "apply refused"},
		}},
		{"an applied bundle kicks under status on demand", []downstream{
			{CommandID: telemetryDemandCommandID, BundleJSON: `{"status_on_demand":true}`},
			{CommandID: "bundle-9", BundleJSON: `{"ebpf_state":{}}`},
		}},
		{"a lost ack ends the stream", []downstream{{CommandID: "bundle-10", BundleJSON: `{"ebpf_state":{}}`, AckFails: true}}},
	} {
		cases = append(cases, golden.Case{Name: c.name,
			Input:    map[string]any{"retained": []string{"batch-1", "batch-2"}, "messages": c.messages},
			Expected: runDownstream(t, c.messages)})
	}
	golden.Check(t, "control", "downstream_messages", cases)
}
