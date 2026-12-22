// Package sampler reads the agent from outside: its CPU time and memory from
// /proc, the CPU accounting of its cgroup, and the counters its local API
// reports. A Snapshot is one reading; two make a window.
package sampler

import (
	"context"
	"errors"
	"fmt"
	"strings"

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

// Snapshot is one reading of the agent.
type Snapshot struct {
	AtNs   int64                   `json:"at_ns"`
	CPU    proc.CPU                `json:"cpu"`
	Mem    proc.Mem                `json:"mem"`
	Cgroup proc.Cgroup             `json:"cgroup"`
	Trace  agentapi.TraceStatus    `json:"trace"`
	FW     agentapi.FirewallStatus `json:"firewall"`
	// StealTicks is the time the host took from the guest, in clock ticks.
	StealTicks uint64 `json:"steal_ticks"`
}

// Snap reads everything once. The monotonic time is taken before the reads, so
// a window never starts after the CPU time it counts. The error names every
// part that could not be read; the snapshot is then not fit for a window.
func (s *Sampler) Snap(ctx context.Context) (Snapshot, error) {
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
	return snap, errors.Join(errs...)
}

// Delta takes differences of counters that only grow, and remembers each one
// that fell: a restarted agent or a bad reading would otherwise wrap around to
// about 1.8e19.
type Delta struct{ bad []string }

// Of returns to - from, or 0 when the counter went backwards.
func (d *Delta) Of(name string, from, to uint64) uint64 {
	if to < from {
		d.bad = append(d.bad, fmt.Sprintf("%s went from %d to %d", name, from, to))
		return 0
	}
	return to - from
}

// Err is nil when every counter read so far grew.
func (d *Delta) Err() error {
	if len(d.bad) == 0 {
		return nil
	}
	return errors.New("counters went backwards: " + strings.Join(d.bad, ", "))
}

// Window is what the agent used between two snapshots. The peak RSS is the
// high-water mark of the later one: the caller resets it at the start of the
// phase and may overwrite it with a later reading.
func Window(a, b Snapshot) (lab.Resource, error) {
	var d Delta
	secs := float64(b.AtNs-a.AtNs) / 1e9
	cpuMs := float64(d.Of("cpu ticks", a.CPU.Total(), b.CPU.Total())) * 1000 / proc.TicksPerSec
	r := lab.Resource{
		Secs:        secs,
		CPUMs:       cpuMs,
		RSSKB:       b.Mem.RSSKB,
		HWMKB:       b.Mem.HWMKB,
		Threads:     b.Mem.Threads,
		StealMs:     float64(d.Of("steal ticks", a.StealTicks, b.StealTicks)) * 1000 / proc.TicksPerSec,
		CgroupMs:    float64(d.Of("cgroup usage", a.Cgroup.UsageUs, b.Cgroup.UsageUs)) / 1e3,
		NrThrottled: d.Of("cgroup throttled periods", a.Cgroup.NrThrottled, b.Cgroup.NrThrottled),
		ThrottledMs: float64(d.Of("cgroup throttled time", a.Cgroup.ThrottledUs, b.Cgroup.ThrottledUs)) / 1e3,
	}
	if secs > 0 {
		r.CPUPct = cpuMs / 10 / secs
	}
	return r, d.Err()
}
