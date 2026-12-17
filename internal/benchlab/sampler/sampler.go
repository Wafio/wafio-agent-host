// Package sampler reads the agent from outside: its CPU time and memory from
// /proc, the CPU accounting of its cgroup, and the counters its local API and
// metrics listener report. A Snapshot is one reading; two make a window.
package sampler

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/wafio/wafio-agent-host/internal/benchlab/agentapi"
	"github.com/wafio/wafio-agent-host/internal/benchlab/clock"
	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
	"github.com/wafio/wafio-agent-host/internal/benchlab/proc"
)

// Sampler reads one agent process.
type Sampler struct {
	PID    int
	Cgroup string // cgroup v2 directory of the agent, empty when it has none
	API    *agentapi.Client
}

// Snapshot is one reading of the agent. A part that could not be read stays
// zero and its error is in Errs.
type Snapshot struct {
	AtNs   int64                   `json:"at_ns"`
	CPU    proc.CPU                `json:"cpu"`
	Mem    proc.Mem                `json:"mem"`
	Cgroup proc.Cgroup             `json:"cgroup"`
	Trace  agentapi.TraceStatus    `json:"trace"`
	FW     agentapi.FirewallStatus `json:"firewall"`
	Series map[string]float64      `json:"series,omitempty"`
	Errs   []string                `json:"errs,omitempty"`
	// StealTicks is the time the host took from the guest, in clock ticks.
	StealTicks uint64 `json:"steal_ticks"`
}

// Snap reads everything once. The monotonic time is taken before the reads, so
// a window never starts after the CPU time it counts.
func (s *Sampler) Snap(ctx context.Context) Snapshot {
	snap := Snapshot{AtNs: clock.Now()}
	var errs []error
	var err error
	if snap.CPU, err = proc.ReadCPU(s.PID); err != nil {
		errs = append(errs, err)
	}
	if snap.Mem, err = proc.ReadMem(s.PID); err != nil {
		errs = append(errs, err)
	}
	if snap.StealTicks, err = proc.ReadSteal(); err != nil {
		errs = append(errs, err)
	}
	if s.Cgroup != "" {
		if snap.Cgroup, err = proc.ReadCgroup(s.Cgroup); err != nil {
			errs = append(errs, err)
		}
	}
	if snap.Trace, err = s.API.Trace(ctx); err != nil {
		errs = append(errs, err)
	}
	if snap.FW, err = s.API.Firewall(ctx); err != nil {
		errs = append(errs, err)
	}
	if snap.Series, err = s.API.Series(ctx); err != nil {
		errs = append(errs, err)
	}
	for _, e := range errs {
		snap.Errs = append(snap.Errs, e.Error())
	}
	return snap
}

// Window is what the agent used between two snapshots. The peak RSS is not
// known from two readings; the caller fills it from the series.
func Window(a, b Snapshot) lab.Resource {
	secs := float64(b.AtNs-a.AtNs) / 1e9
	cpuMs := float64(b.CPU.Total()-a.CPU.Total()) * 1000 / proc.TicksPerSec
	r := lab.Resource{
		Secs:        secs,
		CPUMs:       cpuMs,
		RSSKB:       b.Mem.RSSKB,
		HWMKB:       b.Mem.HWMKB,
		Threads:     b.Mem.Threads,
		StealMs:     float64(b.StealTicks-a.StealTicks) * 1000 / proc.TicksPerSec,
		CgroupMs:    float64(b.Cgroup.UsageUs-a.Cgroup.UsageUs) / 1e3,
		NrThrottled: b.Cgroup.NrThrottled - a.Cgroup.NrThrottled,
		ThrottledMs: float64(b.Cgroup.ThrottledUs-a.Cgroup.ThrottledUs) / 1e3,
	}
	if secs > 0 {
		r.CPUPct = cpuMs / 10 / secs
	}
	return r
}

// ReadSeries loads a JSONL file written by the collect tool.
func ReadSeries(path string) ([]Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []Snapshot
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var s Snapshot
		if err := json.Unmarshal(sc.Bytes(), &s); err != nil {
			return out, errors.Join(errors.New("sample line"), err)
		}
		out = append(out, s)
	}
	return out, sc.Err()
}

// PeakRSS is the largest resident set among the samples taken in [from, to]
// monotonic nanoseconds; 0 when none fall in it.
func PeakRSS(series []Snapshot, from, to int64) uint64 {
	var peak uint64
	for _, s := range series {
		if s.AtNs >= from && s.AtNs <= to {
			peak = max(peak, s.Mem.RSSKB)
		}
	}
	return peak
}
