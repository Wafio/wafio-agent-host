// Package lab holds the console protocol and the result types of a bench-lab
// run: the VM writes LAB- lines, the host reads them back into these types.
package lab

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
)

// Prefix starts every console line the host reads.
const Prefix = "LAB-"

// Phase is the console line kind that carries one result.
const Phase = "PHASE"

// Emit writes "LAB-<kind> <name> <json>" on one line.
func Emit(w io.Writer, kind, name string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s%s %s %s\n", Prefix, kind, name, raw)
	return err
}

// Meta says what was measured.
type Meta struct {
	Release     string `json:"kernel_release"`
	VCPUs       int    `json:"vcpus"`
	MemMB       int    `json:"mem_mb"`
	Agent       string `json:"agent"`
	CPUQuotaPct int    `json:"cpu_quota_pct"`
	MemHighMB   int    `json:"memory_high_mb"`
	MemMaxMB    int    `json:"memory_max_mb"`
	TraceRingMB int    `json:"trace_ring_mb"`
	Probes      int    `json:"trace_probes"`
	// CPFilter is the forward filter the fake control plane sent: "builtin",
	// what a new host gets, or "empty". CPFilterState is what the agent
	// reported of it at the end of the run ("active" when it applies it) and
	// CPFilterKeptBack the events it did not send because of it.
	CPFilter         string `json:"cp_filter"`
	CPFilterState    string `json:"cp_filter_state"`
	CPFilterKeptBack uint64 `json:"cp_filter_kept_back"`
}

// Startup is the time from the exec of the agent to each milestone.
type Startup struct {
	// XDPMs is the first time the program is seen on the interface; ReadyMs
	// the time the local API answers, which the agent opens after the
	// firewall and the trace probes are in.
	XDPMs         float64 `json:"xdp_attached_ms"`
	ReadyMs       float64 `json:"ready_ms"`
	ConnectMs     float64 `json:"connect_ms"`
	FirstPolicyMs float64 `json:"first_policy_ms"`
	TraceProbes   int     `json:"trace_probes"`
}

// Resource is what the agent used in one window.
type Resource struct {
	Secs   float64 `json:"secs"`
	CPUMs  float64 `json:"cpu_ms"`
	CPUPct float64 `json:"cpu_pct"`
	RSSKB  uint64  `json:"rss_kb"`
	// HWMKB is the peak resident set since the start of the phase.
	HWMKB   uint64 `json:"hwm_kb"`
	Threads int    `json:"threads"`
	// CgroupMs is the CPU time the scheduler charged to the agent's cgroup,
	// a check on CPUMs, which counts clock ticks.
	CgroupMs float64 `json:"cgroup_cpu_ms"`
	// StealMs is the CPU time the host took from the guest in the window. A
	// window with much of it measured a busy host and should be run again.
	StealMs     float64 `json:"steal_ms"`
	NrThrottled uint64  `json:"nr_throttled"`
	ThrottledMs float64 `json:"throttled_ms"`
}

// Load is one trace load phase. Its Resource covers the generator's run; the
// agent keeps working after it, so the per-event figures below count the CPU of
// the drain too (DrainSecs long).
type Load struct {
	Mix      string  `json:"mix"`
	Rate     float64 `json:"rate"`
	Achieved float64 `json:"achieved"`
	// Ops is what the generator did and Skipped the operations it dropped
	// because it fell behind its schedule. Produced is the events the kernel
	// made of them: read by the agent, dropped in the ring, or shed (one
	// operation makes between one and four events).
	Ops       uint64 `json:"ops"`
	Skipped   uint64 `json:"skipped"`
	Produced  uint64 `json:"produced"`
	AgentRead uint64 `json:"agent_read"`
	Delivered uint64 `json:"delivered"`
	// KernelDropped and Shed are the kernel's: ring full, and low-value events
	// held back on purpose. QueueDropped and DeliveryLost are the agent's.
	KernelDropped uint64 `json:"kernel_dropped"`
	Shed          uint64 `json:"shed"`
	QueueDropped  uint64 `json:"queue_dropped"`
	DeliveryLost  uint64 `json:"delivery_lost"`
	// PeakQueueDepth is the deepest the agent's send queue was while the
	// generator ran, polled four times a second.
	PeakQueueDepth int     `json:"peak_queue_depth"`
	DrainSecs      float64 `json:"drain_secs"`
	Resource
	// Agent CPU per operation and per event read, gross and without the CPU
	// the idle agent uses over the same time.
	CPUUsPerOp    float64 `json:"cpu_us_per_op"`
	CPUUsPerEvent float64 `json:"cpu_us_per_event"`
	CPUUsNet      float64 `json:"cpu_us_per_event_net"`
	// Wire is the TCP bytes the agent sent in the phase, TLS included, and
	// WirePerEvent those bytes over the trace events delivered.
	WireBytes    uint64  `json:"wire_bytes"`
	WirePerEvent float64 `json:"wire_bytes_per_event"`
}

// Gen is what a load generator reports about its own run.
type Gen struct {
	Rate     float64 `json:"rate"`
	Achieved float64 `json:"achieved"`
	Ops      uint64  `json:"ops"`
	// Skipped counts operations dropped because the generator fell more than
	// a quarter second behind its schedule.
	Skipped uint64 `json:"skipped"`
	StartNs int64  `json:"start_ns"`
	EndNs   int64  `json:"end_ns"`
}

// StepPoint is one rate of the step-up run, with what is needed to tell why
// events were lost: the three places they are lost, the generator's own
// shortfall and the CPU the agent was denied.
type StepPoint struct {
	Rate     float64 `json:"rate"`
	Achieved float64 `json:"achieved"`
	// Skipped is the operations the generator dropped to catch up.
	Skipped        uint64  `json:"gen_skipped"`
	CPUPct         float64 `json:"cpu_pct"`
	Read           uint64  `json:"agent_read"`
	KernelDropped  uint64  `json:"kernel_dropped"`
	QueueDropped   uint64  `json:"queue_dropped"`
	DeliveryLost   uint64  `json:"delivery_lost"`
	Shed           uint64  `json:"shed"`
	PeakQueueDepth int     `json:"peak_queue_depth"`
	NrThrottled    uint64  `json:"nr_throttled"`
	ThrottledMs    float64 `json:"throttled_ms"`
	StealMs        float64 `json:"steal_ms"`
}

// Lost is every event the agent knows it lost at this rate. Shed events are
// not in it: the kernel holds them back on purpose.
func (p StepPoint) Lost() uint64 { return p.KernelDropped + p.QueueDropped + p.DeliveryLost }

// Step is the step-up run: the first rate with loss and the first rate with
// shedding, and why the run ended.
type Step struct {
	Mix      string      `json:"mix"`
	Points   []StepPoint `json:"points"`
	LossRate float64     `json:"loss_rate"`
	ShedRate float64     `json:"shed_rate"`
	// Ended is "loss", "generator" (it could not make the rate) or "limit"
	// (the highest rate was reached with no loss), or "error: <reason>".
	// Shedding is recorded on the way and does not end the run.
	Ended string `json:"ended"`
}

// Latency summarises a series of time spans in microseconds.
type Latency struct {
	N      int `json:"n"`
	Failed int `json:"failed"`
	// FirstError is the first reason a sample failed.
	FirstError string  `json:"first_error,omitempty"`
	P50Us      float64 `json:"p50_us"`
	// P99Us is the largest sample when there are under 100.
	P99Us float64 `json:"p99_us"`
	MaxUs float64 `json:"max_us"`
}

// Summarize builds a Latency from spans in nanoseconds; failed counts the
// attempts that produced none.
func Summarize(spans []int64, failed int) Latency {
	l := Latency{N: len(spans), Failed: failed}
	if len(spans) == 0 {
		return l
	}
	s := slices.Clone(spans)
	slices.Sort(s)
	at := func(q float64) float64 {
		i := int(math.Ceil(q*float64(len(s)))) - 1
		return float64(s[max(0, min(i, len(s)-1))]) / 1e3
	}
	l.P50Us, l.P99Us, l.MaxUs = at(0.50), at(0.99), float64(s[len(s)-1])/1e3
	return l
}

// Kill is the time from the trigger syscall to the death of the process.
type Kill struct {
	Userspace Latency `json:"userspace"`
	Kernel    Latency `json:"kernel"`
}

// BlockPath is the time from handing a block to the agent until the first
// probe packet of that source is dropped, over one path through userspace.
//
// For the local API the span starts before the call. For the control plane it
// starts when the fake control plane writes the push to the stream, so the lab's
// own request to the fake and its building of the state are not in it.
type BlockPath struct {
	Latency
	// APIP50Us is the median of the local API call (jail path).
	APIP50Us float64 `json:"api_p50_us,omitempty"`
	// AdminP50Us is the median round trip to the fake control plane's admin
	// listener (control plane path): the lab's own cost, not the agent's.
	AdminP50Us float64 `json:"admin_p50_us,omitempty"`
}

// Block holds the block paths that go through the agent's userspace.
type Block struct {
	Jail BlockPath `json:"jail"`
	CP   BlockPath `json:"control_plane"`
}

// KernelOnlyDrops are the drops the kernel decides alone: no userspace step
// is in them to time, so they are counted as load and not as latency.
var KernelOnlyDrops = []string{"syn_flood", "rate_limit", "port_scan", "anomaly_flags", "port_policy_default"}

// Packet is a packet load phase.
type Packet struct {
	Kind     string  `json:"kind"`
	Rate     float64 `json:"rate"`
	Achieved float64 `json:"achieved"`
	Sent     uint64  `json:"sent"`
	Sources  int     `json:"sources"`
	// Resource covers the sender's run. CPUUsPerPacket counts the agent's CPU
	// until the control plane stopped receiving events, less the idle agent's.
	Resource
	CPUUsPerPacket float64 `json:"cpu_us_per_packet"`
	PerfLost       uint64  `json:"perf_lost"`
	QueueDropped   uint64  `json:"queue_dropped"`
	Delivered      uint64  `json:"delivered_events"`
}

// The files the kill probe touches. A userspace-matched Kill policy names the
// first by path; a kernel-enforced one names the memfd_create event type, so
// the second is only a label.
const (
	KillTriggerPath = "/tmp/wlab-kill-trigger"
	KillUserPolicy  = "lab-kill-userspace"
	KillKernPolicy  = "lab-kill-kernel"
)

// Result is one run of the lab: what ran and every phase's numbers.
type Result struct {
	Meta    Meta     `json:"meta"`
	Startup Startup  `json:"startup"`
	Idle    Resource `json:"idle"`
	Steady  Load     `json:"steady"`
	Burst   Load     `json:"burst"`
	Step    Step     `json:"step"`
	Kill    Kill     `json:"kill"`
	Block   Block    `json:"block"`
	Packets []Packet `json:"packets"`
	// KernelOnly names the drops that have no userspace latency to time.
	KernelOnly []string `json:"kernel_only_drops"`
	// Notes lists phases that failed or were cut short, with the reason.
	Notes []string `json:"notes,omitempty"`
}
