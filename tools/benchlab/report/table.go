package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
)

type row struct {
	name string
	vals []string
}

// table prints one column per result file.
func table(files []string, md bool) error {
	var results []lab.Result
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var r lab.Result
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		results = append(results, r)
	}
	var rows []row
	for _, r := range results {
		for i, line := range summary(r) {
			if len(rows) <= i {
				rows = append(rows, row{name: line.name})
			}
			rows[i].vals = append(rows[i].vals, line.val)
		}
	}
	render(files, rows, md)
	return nil
}

func render(heads []string, rows []row, md bool) {
	w := 0
	for _, r := range rows {
		w = max(w, len(r.name))
	}
	cell := func(name string, vals []string) {
		if md {
			fmt.Printf("| %s | %s |\n", name, strings.Join(vals, " | "))
			return
		}
		fmt.Printf("%-*s  %s\n", w, name, strings.Join(vals, "   "))
	}
	short := make([]string, len(heads))
	for i, h := range heads {
		short[i] = h[strings.LastIndexByte(h, '/')+1:]
	}
	cell("", short)
	if md {
		fmt.Printf("|---|%s\n", strings.Repeat("---|", len(heads)))
	}
	for _, r := range rows {
		cell(r.name, r.vals)
	}
}

type line struct{ name, val string }

func summary(r lab.Result) []line {
	m := r.Meta
	out := []line{
		{"kernel", m.Release},
		{"vCPUs, memory MB", fmt.Sprintf("%d, %d", m.VCPUs, m.MemMB)},
		{"startup: xdp, ready, first policy ms", fmt.Sprintf("%.0f, %.0f, %.0f", r.Startup.XDPMs, r.Startup.ReadyMs, r.Startup.FirstPolicyMs)},
		{"idle: cpu % (cgroup %), steal %, rss MB, threads", fmt.Sprintf("%.2f (%.2f), %.1f, %.1f, %d", r.Idle.CPUPct, cgroupPct(r.Idle), stealPct(r.Idle), mb(r.Idle.RSSKB), r.Idle.Threads)},
	}
	out = append(out, loadLines("steady", r.Steady)...)
	out = append(out, loadLines("burst", r.Burst)...)
	if r.Step.Ended != "" {
		out = append(out, line{"step: first loss, first shed, ended", fmt.Sprintf("%.0f, %.0f, %s", r.Step.LossRate, r.Step.ShedRate, r.Step.Ended)})
	}
	if r.Kill.Userspace.N+r.Kill.Userspace.Failed > 0 {
		out = append(out,
			line{"kill userspace p50, p99 ms (ok/failed)", latency(r.Kill.Userspace, 1000)},
			line{"kill kernel p50, p99 us (ok/failed)", latency(r.Kill.Kernel, 1)})
	}
	if r.Block.Jail.N+r.Block.Jail.Failed > 0 {
		out = append(out,
			line{"block jail p50, p99 ms, api p50 us", blockPath(r.Block.Jail)},
			line{"block control plane p50, p99 ms, api p50 us", blockPath(r.Block.CP)})
	}
	for _, p := range r.Packets {
		out = append(out, line{"packets " + p.Kind + ": pps, cpu % (cgroup %), steal %, us/packet", fmt.Sprintf("%.0f, %.1f (%.1f), %.1f, %.2f", p.Achieved, p.CPUPct, cgroupPct(p.Resource), stealPct(p.Resource), p.CPUUsPerPacket)})
	}
	return out
}

func loadLines(name string, l lab.Load) []line {
	if l.Ops == 0 {
		return nil
	}
	return []line{
		{name + ": ops/s, cpu % (cgroup %), steal %, rss peak MB", fmt.Sprintf("%.0f, %.1f (%.1f), %.1f, %.1f", l.Achieved, l.CPUPct, cgroupPct(l.Resource), stealPct(l.Resource), mb(l.RSSPeakKB))},
		{name + ": cpu us per event gross, net", fmt.Sprintf("%.2f, %.2f", l.CPUUsPerEvent, l.CPUUsNet)},
		{name + ": produced, read, delivered", fmt.Sprintf("%d, %d, %d", l.Produced, l.AgentRead, l.Delivered)},
		{name + ": kernel dropped, shed, queue, lost", fmt.Sprintf("%d, %d, %d, %d", l.KernelDropped, l.Shed, l.QueueDropped, l.DeliveryLost)},
		{name + ": wire bytes per event", fmt.Sprintf("%.1f", l.WirePerEvent)},
	}
}

func cgroupPct(r lab.Resource) float64 {
	if r.Secs == 0 {
		return 0
	}
	return r.CgroupMs / 10 / r.Secs
}

func stealPct(r lab.Resource) float64 {
	if r.Secs == 0 {
		return 0
	}
	return r.StealMs / 10 / r.Secs
}

func mb(kb uint64) float64 { return float64(kb) / 1024 }

// latency prints p50 and p99, in microseconds divided by div.
func latency(l lab.Latency, div float64) string {
	return fmt.Sprintf("%.2f, %.2f (%d/%d)", l.P50Us/div, l.P99Us/div, l.N, l.Failed)
}

func blockPath(b lab.BlockPath) string {
	return fmt.Sprintf("%s, %.0f", latency(b.Latency, 1000), b.APIP50Us)
}
