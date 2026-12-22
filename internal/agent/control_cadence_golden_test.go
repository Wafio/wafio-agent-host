//go:build linux

package agent

import (
	"math"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/agentcore"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type demandStep struct {
	AtMs    int64  `json:"at_ms"`
	Op      string `json:"op"`
	Payload string `json:"payload,omitempty"`
}

// demandState is what the stream's loops read after a step.
type demandState struct {
	Kick              bool  `json:"kick"`
	SnapshotsDue      bool  `json:"snapshots_due"`
	SlowDue           bool  `json:"slow_due"`
	MetricsIntervalMs int64 `json:"metrics_interval_ms"`
	MetricsDue        bool  `json:"metrics_due"`
	Gzip              bool  `json:"gzip"`
}

func runDemandSteps(t *testing.T, steps []demandStep) []demandState {
	t.Helper()
	d := newTelemetryDemand()
	var lastMetrics time.Time
	var states []demandState
	for _, s := range steps {
		now := goldenTime.Add(time.Duration(s.AtMs) * time.Millisecond)
		switch s.Op {
		case "command":
			d.handle([]byte(s.Payload), now)
		case "snapshots_sent":
			d.sent(now)
		case "slow_sent":
			d.slowSent(now)
		case "metrics_sent":
			lastMetrics = now
		case "config_applied":
			d.configApplied()
		case "check":
		default:
			t.Fatalf("unknown op %q", s.Op)
		}
		state := demandState{
			SnapshotsDue:      d.due(now),
			SlowDue:           d.slowDue(now),
			MetricsIntervalMs: d.metricsInterval(now).Milliseconds(),
			MetricsDue:        d.metricsDue(now, lastMetrics),
			Gzip:              d.gzip(),
		}
		select {
		case <-d.kick:
			state.Kick = true
		default:
		}
		states = append(states, state)
	}
	return states
}

func command(atMs int64, payload string) demandStep {
	return demandStep{AtMs: atMs, Op: "command", Payload: payload}
}

func op(atMs int64, name string) demandStep { return demandStep{AtMs: atMs, Op: name} }

func allSent(atMs int64) []demandStep {
	return []demandStep{op(atMs, "snapshots_sent"), op(atMs, "slow_sent"), op(atMs, "metrics_sent")}
}

func steps(parts ...any) []demandStep {
	var out []demandStep
	for _, p := range parts {
		switch v := p.(type) {
		case demandStep:
			out = append(out, v)
		case []demandStep:
			out = append(out, v...)
		}
	}
	return out
}

func TestGoldenTelemetryDemand(t *testing.T) {
	var cases []golden.Case
	for _, c := range []struct {
		name  string
		steps []demandStep
	}{
		{"no demand message: everything stays live", steps(op(0, "check"), allSent(0), op(999, "check"), op(1000, "check"), op(3000, "check"))},
		{"on demand: snapshots go every minute without a viewer", steps(command(0, `{}`), allSent(0),
			op(1000, "check"), op(59_999, "check"), op(60_000, "check"))},
		{"a viewer gets snapshots at once", steps(command(0, `{}`), allSent(0),
			command(10_000, `{"live_for_sec":60}`), op(69_999, "snapshots_sent"), op(70_000, "check"))},
		{"no kick right after a send", steps(allSent(0), command(2999, `{"live_for_sec":30}`))},
		{"a shorter window does not cut a longer one", steps(command(0, `{"live_for_sec":600}`), command(1000, `{"live_for_sec":10}`),
			allSent(1000), op(100_000, "check"))},
		{"a window lasts at most ten minutes", steps(command(0, `{"live_for_sec":100000}`), op(599_000, "snapshots_sent"), op(599_999, "check"), op(600_000, "check"))},
		{"a negative window counts as none", steps(command(0, `{"live_for_sec":-5}`), allSent(0), op(1000, "check"))},
		{"status on demand: idle cadence", steps(command(0, `{"status_on_demand":true}`), allSent(0),
			op(1000, "check"), op(3000, "check"), op(28_499, "check"), op(28_500, "check"), op(30_000, "check"))},
		{"status window opens and closes", steps(command(0, `{"status_on_demand":true}`), allSent(0),
			command(10_000, `{"status_on_demand":true,"status_live_for_sec":60}`), op(10_000, "metrics_sent"),
			op(11_000, "check"), op(69_999, "slow_sent"), op(70_000, "check"))},
		{"a snapshot window also makes status live", steps(command(0, `{"status_on_demand":true}`), allSent(0),
			command(10_000, `{"live_for_sec":20}`), op(29_999, "check"), op(30_000, "check"))},
		{"an applied bundle kicks only with status on demand", steps(op(0, "config_applied"), command(0, `{}`), op(1000, "config_applied"),
			command(2000, `{"status_on_demand":true}`), allSent(2000), op(2000, "config_applied"))},
		{"gzip stays announced", steps(command(0, `{"telemetry_gzip":true}`), command(1000, `{"telemetry_gzip":false}`))},
		{"malformed messages change nothing", steps(command(0, `not json`), command(0, `{"live_for_sec":"60","telemetry_gzip":true}`),
			command(0, `[]`), allSent(0), op(1000, "check"))},
		{"null and unknown fields count as absent", steps(command(0, `{"live_for_sec":null,"other":1}`), allSent(0), op(1000, "check"))},
	} {
		cases = append(cases, golden.Case{Name: c.name, Input: c.steps, Expected: runDemandSteps(t, c.steps)})
	}
	golden.Check(t, "control", "telemetry_demand", cases)
}

func TestGoldenBatchDue(t *testing.T) {
	type input struct {
		SinceLastMs int64 `json:"since_last_ms"`
		Backlog     bool  `json:"backlog"`
		Urgent      bool  `json:"urgent"`
		Full        bool  `json:"full"`
	}
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   input
	}{
		{"waits inside the interval", input{SinceLastMs: 999}},
		{"due after the interval", input{SinceLastMs: 1000}},
		{"backlog goes at once", input{Backlog: true}},
		{"urgent event goes at once", input{Urgent: true}},
		{"full batch goes at once", input{Full: true}},
	} {
		now := goldenTime.Add(time.Duration(c.in.SinceLastMs) * time.Millisecond)
		due := ebpfTelemetryBatchDue(now, goldenTime, c.in.Backlog, c.in.Urgent, c.in.Full)
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: due})
	}
	golden.Check(t, "control", "batch_due", cases)
}

func TestGoldenLimits(t *testing.T) {
	q := ebpfTelemetryRetention
	ms := func(d time.Duration) int64 { return d.Milliseconds() }
	golden.Check(t, "control", "limits", []golden.Case{
		{Name: "retention", Input: "telemetry batches kept for a receipt", Expected: map[string]any{
			"max_batches": q.maxBatches, "max_bytes": q.maxBytes, "ttl_ms": ms(q.ttl)}},
		{Name: "batches", Input: "fast telemetry", Expected: map[string]any{
			"per_tick": ebpfTelemetryBatchesPerTick, "interval_ms": ms(ebpfTelemetryBatchInterval),
			"entries_per_kind": fastBatchLimit, "final_flush_ms": ms(ebpfFinalFlushTimeout)}},
		{Name: "cadence", Input: "telemetry demand", Expected: map[string]any{
			"live_ms": ms(telemetryLiveInterval), "idle_ms": ms(telemetryIdleInterval),
			"status_idle_ms": ms(telemetryStatusIdleInterval), "metrics_live_ms": ms(telemetryMetricsLiveInterval),
			"live_max_ms": ms(telemetryLiveMax), "rule_stats_full_ms": ms(ruleStatsFullInterval)}},
		{Name: "forward filter", Input: "rule hits reported per batch", Expected: map[string]any{
			"max_hits_per_rule": traceForwardHitMax}},
	})
}

// jitterRange samples Jitter often enough to find its bounds to 1 %.
func jitterRange(d time.Duration) (low, high float64) {
	low, high = math.Inf(1), math.Inf(-1)
	for range 100_000 {
		f := float64(agentcore.Jitter(d)) / float64(d)
		low, high = min(low, f), max(high, f)
	}
	return math.Round(low*100) / 100, math.Round(high*100) / 100
}

func TestGoldenReconnectBackoff(t *testing.T) {
	var cases []golden.Case
	for _, c := range []struct {
		name    string
		livedMs []int64
	}{
		{"doubles to the cap", []int64{0, 0, 0, 0, 0, 0, 0, 0}},
		{"a stream up for a minute starts again", []int64{0, 0, 0, 60_000, 0}},
		{"just under a minute keeps doubling", []int64{0, 0, 59_999}},
		{"a healthy first stream", []int64{600_000, 0}},
	} {
		var backoff agentcore.ReconnectBackoff
		var waits []int64
		for _, ms := range c.livedMs {
			waits = append(waits, backoff.Delay(time.Duration(ms)*time.Millisecond).Milliseconds())
		}
		cases = append(cases, golden.Case{Name: c.name, Input: map[string]any{"lived_ms": c.livedMs},
			Expected: map[string]any{"wait_ms": waits}})
	}
	low, high := jitterRange(10 * time.Second)
	cases = append(cases, golden.Case{Name: "jitter bounds", Input: map[string]any{"wait_ms": 10_000},
		Expected: map[string]any{"low_factor": low, "high_factor": high}})
	golden.Check(t, "control", "reconnect_backoff", cases)
}
