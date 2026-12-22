//go:build linux

package agent

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/telemetrygz"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-agent-host/internal/golden"
)

// payloadBatch is what one fast telemetry batch is built from.
type payloadBatch struct {
	Trace       []wafebpf.TraceEvent          `json:"trace_events,omitempty"`
	Firewall    []wafebpf.Event               `json:"firewall_events,omitempty"`
	Enforcement []wafebpf.EnforcementLogEntry `json:"enforcement,omitempty"`
	Metrics     *wafebpf.Metrics              `json:"metrics,omitempty"`
	SendFails   bool                          `json:"send_fails,omitempty"`
}

type payloadInput struct {
	Gzip    bool            `json:"gzip"`
	Filter  json.RawMessage `json:"forward_filter,omitempty"`
	Batches []payloadBatch  `json:"batches"`
}

type sentAck struct {
	CommandID string          `json:"command_id"`
	Ok        bool            `json:"ok"`
	InPayload bool            `json:"gzip_in_payload"`
	Payload   json.RawMessage `json:"payload"`
}

type payloadResult struct {
	Sent       []sentAck `json:"sent"`
	Suppressed uint64    `json:"forward_filtered_suppressed"`
	Unstored   uint64    `json:"forward_filtered_unstored"`
}

// readTelemetryAck returns the JSON a telemetry ack carries, in either form.
func readTelemetryAck(t *testing.T, ack *agentv1.CommandAck) sentAck {
	t.Helper()
	out := sentAck{CommandID: ack.GetCommandId(), Ok: ack.GetOk(), Payload: json.RawMessage(ack.GetError())}
	if len(ack.GetPayload()) == 0 {
		return out
	}
	if _, ok := telemetrygz.DeclaredSize(ack.GetPayload()); !ok {
		t.Fatal("the control plane would refuse this gzip member")
	}
	zr, err := gzip.NewReader(bytes.NewReader(ack.GetPayload()))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	out.InPayload, out.Payload = true, body
	return out
}

var pendingBytes = regexp.MustCompile(`"pending_bytes":[1-9][0-9]*`)

// normaliseBatch hides the random batch id and the retained byte count, which
// depends on the id's length and the encoder.
func normaliseBatch(body []byte, batchID string) json.RawMessage {
	body = bytes.Replace(body, []byte(batchID), []byte("<batch_id>"), 1)
	return pendingBytes.ReplaceAll(body, []byte(`"pending_bytes":"<nonzero>"`))
}

// fastPayload collects the trace parts as the stream does. The firewall parts
// need a loaded dataplane, so they are encoded here the way collectFastBatch
// encodes them.
func fastPayload(t *testing.T, pc *PushClient, forward *traceForwardFilter, b payloadBatch) *PushPayload {
	t.Helper()
	for _, e := range b.Trace {
		pc.traceMgr.RecordEvent(e)
	}
	payload := &PushPayload{}
	pc.collectFastBatch(payload, false, forward)
	for _, e := range b.Firewall {
		payload.Events = append(payload.Events, mustJSON(t, e))
	}
	for _, e := range b.Enforcement {
		payload.Enforcement = append(payload.Enforcement, mustJSON(t, e))
	}
	if b.Metrics != nil {
		payload.Metrics = mustJSON(t, b.Metrics)
	}
	return payload
}

func runPayloadCase(t *testing.T, in payloadInput) payloadResult {
	t.Helper()
	freshTelemetry(t)
	demand := newTelemetryDemand()
	if in.Gzip {
		demand.handle([]byte(`{"telemetry_gzip":true}`), goldenTime)
	}
	forward := newTraceForwardFilter()
	defer forward.close()
	if in.Filter != nil {
		forward.handle(in.Filter)
	}
	pc := &PushClient{traceMgr: quietTraceManager()}
	var before, after wafebpf.TraceStatus
	fillTraceForwardStatus(&before)
	var res payloadResult
	for _, b := range in.Batches {
		payload := fastPayload(t, pc, forward, b)
		sendEBPFTelemetry(func(m *agentv1.AgentMessage) error {
			ack := readTelemetryAck(t, m.GetAck())
			ack.Payload = normaliseBatch(ack.Payload, payload.BatchID)
			res.Sent = append(res.Sent, ack)
			if b.SendFails {
				return errors.New("stream closed")
			}
			return nil
		}, demand, payload)
	}
	fillTraceForwardStatus(&after)
	res.Suppressed = after.ForwardFilteredSuppressed - before.ForwardFilteredSuppressed
	res.Unstored = after.ForwardFilteredUnstored - before.ForwardFilteredUnstored
	return res
}

func goldenEvent(eventType uint32, name, category, comm string, severity uint32) wafebpf.TraceEvent {
	return wafebpf.TraceEvent{
		ActivityOutcome: "attempted", Timestamp: "2025-01-02T03:04:05Z", TimestampNs: goldenTime.UnixNano(),
		CgroupID: 77, PID: 4200, TID: 4201, PPID: 1, UID: 33, GID: 33,
		EventType: eventType, EventName: name, Category: category,
		Severity: severity, SeverityName: []string{"info", "low", "medium", "high", "critical"}[severity],
		Comm: comm, ActionName: "monitor",
	}
}

func fileEvent(comm, path string, severity uint32) wafebpf.TraceEvent {
	e := goldenEvent(3, "openat", "file", comm, severity)
	e.Filename = path
	return e
}

func mixedBatch() payloadBatch {
	exec := goldenEvent(1, "execve", "process", "sh", 2)
	exec.EventID, exec.ProcessStartNs, exec.ParentComm = "ev-exec", 123456789012, "nginx"
	exec.Filename, exec.Args, exec.Cwd = "/bin/sh", `sh -c "id <&2>"`, "/var/www"
	connect := goldenEvent(4, "connect", "network", "curl", 1)
	connect.Port, connect.AddrFamily, connect.Addr = 443, 2, "203.0.113.7"
	connect.ContainerID, connect.ContainerName, connect.ContainerImage = "0123456789ab", "web", "nginx:1.27"
	connect.IsContainer, connect.K8sPod, connect.K8sNamespace, connect.K8sServiceAccount = true, "web-1", "shop", "default"
	lost := goldenEvent(15, "ptrace", "security", "gdb", 3)
	lost.Flags, lost.RetVal, lost.Detail, lost.Description = 16, -1, 7, "attach"
	lost.Action, lost.ActionName, lost.PolicyID = 1, "alert", 9
	return payloadBatch{
		Trace:    []wafebpf.TraceEvent{exec, connect, lost},
		Firewall: []wafebpf.Event{filled[wafebpf.Event](), {Timestamp: goldenTime, SrcIP: "2001:db8::1", DstIP: "2001:db8::2", Proto: "UDP", Action: "drop", Reason: "blocklist"}},
		Enforcement: []wafebpf.EnforcementLogEntry{filled[wafebpf.EnforcementLogEntry](), {
			Timestamp: "2025-01-02T03:04:05Z", PolicyID: 3, PolicyName: "no shells", Action: "alert", Success: true, Mode: "userspace", Event: exec}},
		Metrics: ptr(filled[wafebpf.Metrics]()),
	}
}

func ptr[T any](v T) *T { return &v }

func TestGoldenTelemetryPayloads(t *testing.T) {
	filter, _ := forwardTestFilter(t)
	quiet := fileEvent("quiet", "/opt/app/data", 0)
	tagged := fileEvent("app", "/usr/lib/x.so", 0)
	stored := goldenEvent(1, "execve", "process", "sh", 3)
	one := payloadBatch{Trace: []wafebpf.TraceEvent{stored}}
	inputs := []struct {
		name string
		in   payloadInput
	}{
		{"empty batch", payloadInput{Batches: []payloadBatch{{}}}},
		{"every part, plain JSON", payloadInput{Batches: []payloadBatch{mixedBatch()}}},
		{"every part, gzip", payloadInput{Gzip: true, Batches: []payloadBatch{mixedBatch()}}},
		{"forward filter drops and reports hits", payloadInput{Filter: filter, Batches: []payloadBatch{
			{Trace: []wafebpf.TraceEvent{quiet, quiet, tagged, stored}},
			{Trace: []wafebpf.TraceEvent{quiet}},
		}}},
		{"unreadable forward filter sends everything", payloadInput{Filter: json.RawMessage(`{"revision":1}`),
			Batches: []payloadBatch{{Trace: []wafebpf.TraceEvent{quiet}}}}},
		{"a failed send is counted and the batch stays pending", payloadInput{Batches: []payloadBatch{
			{Trace: []wafebpf.TraceEvent{stored}, SendFails: true}, one,
		}}},
	}
	var cases []golden.Case
	for _, c := range inputs {
		input := mustJSON(t, c.in)
		cases = append(cases, golden.Case{Name: c.name, Input: input, Expected: runPayloadCase(t, c.in)})
	}
	golden.Check(t, "control", "telemetry_payloads", cases)
}

func TestGoldenTelemetryGzip(t *testing.T) {
	type input struct {
		Copies    int `json:"copies"`
		ArgsBytes int `json:"args_bytes"`
	}
	type expected struct {
		Events        int    `json:"events"`
		PaddedBatches uint64 `json:"padded_batches_after"`
	}
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   input
	}{
		{"ordinary batch is not padded", input{Copies: 3}},
		{"identical events are padded to the ratio cap", input{Copies: 400}},
		{"a long repeated argument is padded", input{Copies: 1, ArgsBytes: 60_000}},
	} {
		freshTelemetry(t)
		demand := newTelemetryDemand()
		demand.handle([]byte(`{"telemetry_gzip":true}`), goldenTime)
		e := goldenEvent(1, "execve", "process", "sh", 2)
		e.Args = strings.Repeat("a", c.in.ArgsBytes)
		payload := &PushPayload{}
		for range c.in.Copies {
			payload.addTraceEvent(&e, nil)
		}
		var events int
		sendEBPFTelemetry(func(m *agentv1.AgentMessage) error {
			var body struct {
				TraceEvents []json.RawMessage `json:"trace_events"`
			}
			if err := json.Unmarshal(readTelemetryAck(t, m.GetAck()).Payload, &body); err != nil {
				t.Fatal(err)
			}
			events = len(body.TraceEvents)
			return nil
		}, demand, payload)
		cases = append(cases, golden.Case{Name: c.name, Input: c.in,
			Expected: expected{Events: events, PaddedBatches: telemetryPaddedBatches.Load()}})
	}
	golden.Check(t, "control", "telemetry_gzip", cases)
}
