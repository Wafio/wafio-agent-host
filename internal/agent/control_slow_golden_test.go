//go:build linux

package agent

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/agentcore"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-agent-host/internal/golden"
)

// slowInput is what the slow payload is built from.
type slowInput struct {
	Filter      json.RawMessage          `json:"forward_filter,omitempty"`
	HostInfo    agentcore.HostInfo       `json:"host_info"`
	EBPFStatus  wafebpf.Status           `json:"ebpf_status"`
	TraceStatus wafebpf.TraceStatus      `json:"trace_status"`
	TraceStats  wafebpf.TraceStats       `json:"trace_stats"`
	Connections []wafebpf.Connection     `json:"connections"`
	Bandwidth   []wafebpf.BandwidthEntry `json:"bandwidth"`
	RuleStats   RuleStatsSnapshot        `json:"rule_stats"`
}

// slowPayload builds the parts as collectMediumWith does, from given values
// instead of a loaded dataplane.
func slowPayload(t *testing.T, in slowInput) *PushPayload {
	t.Helper()
	status := in.TraceStatus
	fillTraceForwardStatus(&status)
	payload := &PushPayload{
		HostInfo:    &in.HostInfo,
		EBPFStatus:  mustJSON(t, in.EBPFStatus),
		TraceStatus: mustJSON(t, status),
		TraceStats:  mustJSON(t, in.TraceStats),
	}
	for _, c := range in.Connections {
		payload.Connections = append(payload.Connections, mustJSON(t, c))
	}
	for _, b := range in.Bandwidth {
		payload.Bandwidth = append(payload.Bandwidth, mustJSON(t, b))
	}
	rules := in.RuleStats
	rules.Blocklist = slices.Clone(rules.Blocklist)
	rules.sort()
	payload.RuleStats = (&ruleStatsDelta{}).filter(&rules, goldenTime)
	return payload
}

func unsortedRules() RuleStatsSnapshot {
	return RuleStatsSnapshot{
		Blocklist:     []wafebpf.BlocklistEntry{{IP: "198.51.100.9", HitCount: 2}, {IP: "192.0.2.1", HitCount: 5}},
		TracePolicies: []tracePolicyHitEntry{{PolicyID: 1, HitCount: 4}},
	}
}

func TestGoldenTelemetrySlowPayload(t *testing.T) {
	filter, _ := forwardTestFilter(t)
	full := slowInput{
		HostInfo:    filled[agentcore.HostInfo](),
		EBPFStatus:  filled[wafebpf.Status](),
		TraceStatus: filled[wafebpf.TraceStatus](),
		TraceStats:  filled[wafebpf.TraceStats](),
		Connections: []wafebpf.Connection{filled[wafebpf.Connection]()},
		Bandwidth:   []wafebpf.BandwidthEntry{filled[wafebpf.BandwidthEntry]()},
		RuleStats:   unsortedRules(),
	}
	filtering := full
	filtering.Filter = filter
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   slowInput
	}{
		{"every field set", full},
		{"active forwarding filter shows in the trace status", filtering},
		{"zero values: which keys stay", slowInput{}},
	} {
		freshTelemetry(t)
		forward := newTraceForwardFilter()
		if c.in.Filter != nil {
			forward.handle(c.in.Filter)
		}
		input := mustJSON(t, c.in)
		payload := slowPayload(t, c.in)
		var sent sentAck
		sendEBPFTelemetry(func(m *agentv1.AgentMessage) error {
			sent = readTelemetryAck(t, m.GetAck())
			return nil
		}, nil, payload)
		forward.close()
		sent.Payload = normaliseBatch(sent.Payload, payload.BatchID)
		cases = append(cases, golden.Case{Name: c.name, Input: input, Expected: sent})
	}
	golden.Check(t, "control", "telemetry_slow", cases)
}

func TestGoldenRuleStatsDelta(t *testing.T) {
	type report struct {
		AfterSec int                `json:"after_sec"`
		Snapshot *RuleStatsSnapshot `json:"snapshot"`
	}
	base := unsortedRules()
	base.sort()
	hit := base
	hit.TracePolicies = []tracePolicyHitEntry{{PolicyID: 1, HitCount: 5}}
	emptied := hit
	emptied.Blocklist = nil
	var cases []golden.Case
	for _, c := range []struct {
		name    string
		reports []report
	}{
		{"first report sends every list, then only what changed", []report{{0, &base}, {3, &base}, {6, &hit}}},
		{"every list again after five minutes", []report{{0, &base}, {299, &base}, {300, &base}, {301, &base}}},
		{"an emptied list sends an empty report", []report{{0, &hit}, {3, &emptied}}},
		{"no rules at all still reports once", []report{{0, &RuleStatsSnapshot{}}, {3, &RuleStatsSnapshot{}}}},
		{"nothing collected", []report{{0, nil}}},
	} {
		delta := &ruleStatsDelta{}
		var sent []*RuleStatsSnapshot
		for _, r := range c.reports {
			sent = append(sent, delta.filter(r.Snapshot, goldenTime.Add(time.Duration(r.AfterSec)*time.Second)))
		}
		cases = append(cases, golden.Case{Name: c.name, Input: c.reports, Expected: sent})
	}
	golden.Check(t, "control", "rule_stats", cases)
}
