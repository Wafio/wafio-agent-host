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
		{"control plane filter sent, state at the agent, events kept back", fmt.Sprintf("%s, %s, %d", m.CPFilter, m.CPFilterState, m.CPFilterKeptBack)},
		{"startup: xdp, ready, first policy ms", fmt.Sprintf("%.0f, %.0f, %.0f", r.Startup.XDPMs, r.Startup.ReadyMs, r.Startup.FirstPolicyMs)},
		{"idle: cpu % (cgroup %), steal %, rss MB, threads", fmt.Sprintf("%.2f (%.2f), %.1f, %.1f, %d", r.Idle.CPUPct, cgroupPct(r.Idle), stealPct(r.Idle, m.VCPUs), mb(r.Idle.RSSKB), r.Idle.Threads)},
	}
	out = append(out, loadLines("steady", r.Steady, m.VCPUs)...)
	out = append(out, loadLines("burst", r.Burst, m.VCPUs)...)
	if r.Step.Ended != "" {
		out = append(out, line{"step: first loss, first shed, ended", fmt.Sprintf("%.0f, %.0f, %s", r.Step.LossRate, r.Step.ShedRate, r.Step.Ended)})
		out = append(out, stepLines(r.Step)...)
	}
	if r.Kill.Userspace.N+r.Kill.Userspace.Failed > 0 {
		out = append(out,
			line{"kill userspace p50, max ms (ok/failed)", latency(r.Kill.Userspace, 1000)},
			line{"kill kernel p50, max us (ok/failed)", latency(r.Kill.Kernel, 1)})
	}
	if r.Block.Jail.N+r.Block.Jail.Failed > 0 {
		out = append(out,
			line{"block jail p50, max ms, api p50 us", blockPath(r.Block.Jail, r.Block.Jail.APIP50Us)},
			line{"block control plane p50, max ms, admin round trip p50 us (not in the span)", blockPath(r.Block.CP, r.Block.CP.AdminP50Us)})
	}
	for _, p := range r.Packets {
		out = append(out, line{"packets " + p.Kind + ": pps, cpu % (cgroup %), steal %, us/packet", fmt.Sprintf("%.0f, %.1f (%.1f), %.1f, %.2f", p.Achieved, p.CPUPct, cgroupPct(p.Resource), stealPct(p.Resource, m.VCPUs), p.CPUUsPerPacket)})
	}
	return out
}

func loadLines(name string, l lab.Load, vcpus int) []line {
	if l.Ops == 0 {
		return nil
	}
	return []line{
		{name + ": ops/s, cpu % (cgroup %) of the run, steal %, rss peak MB", fmt.Sprintf("%.0f, %.1f (%.1f), %.1f, %.1f", l.Achieved, l.CPUPct, cgroupPct(l.Resource), stealPct(l.Resource, vcpus), mb(l.HWMKB))},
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

// stealPct is the steal time as a share of all the guest's vCPUs.
func stealPct(r lab.Resource, vcpus int) float64 {
	if r.Secs == 0 || vcpus == 0 {
		return 0
	}
	return r.StealMs / 10 / r.Secs / float64(vcpus)
}

func mb(kb uint64) float64 { return float64(kb) / 1024 }

// latency prints the median and the maximum, in microseconds divided by div.
// Under 100 samples the 99th percentile is the maximum, so it is not shown.
func latency(l lab.Latency, div float64) string {
	return fmt.Sprintf("%.2f, %.2f (%d/%d)", l.P50Us/div, l.MaxUs/div, l.N, l.Failed)
}

func blockPath(b lab.BlockPath, callP50Us float64) string {
	return fmt.Sprintf("%s, %.0f", latency(b.Latency, 1000), callP50Us)
}

// stepLines show where the run ended: the last rate tried, with the places it
// lost events and the signs of an agent or a guest short of CPU.
func stepLines(st lab.Step) []line {
	if len(st.Points) == 0 {
		return nil
	}
	p := st.Points[len(st.Points)-1]
	return []line{
		{"step last rate: ops/s, generator skipped, cpu %", fmt.Sprintf("%.0f, %d, %.1f", p.Achieved, p.Skipped, p.CPUPct)},
		{"step last rate: ring dropped, queue dropped, delivery lost, shed", fmt.Sprintf("%d, %d, %d, %d", p.KernelDropped, p.QueueDropped, p.DeliveryLost, p.Shed)},
		{"step last rate: peak queue, throttled periods, throttled ms, steal ms", fmt.Sprintf("%d, %d, %.0f, %.0f", p.PeakQueueDepth, p.NrThrottled, p.ThrottledMs, p.StealMs)},
	}
}
