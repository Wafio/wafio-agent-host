package main

import (
	"context"
	"strconv"
	"time"

	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
	"github.com/wafio/wafio-agent-host/internal/benchlab/sampler"
)

const (
	drainLimit = 15 * time.Second
	settlePoll = 500 * time.Millisecond
	// settleNoise and settleDepth are the events per poll and the queue length
	// that still count as quiet.
	settleNoise = 10
	settleDepth = 50
	wireLimit   = 25 * time.Second
)

// settle waits for the agent to read what is left in the ring and for its send
// queue to run down, then returns a reading. The lab's own requests make a few
// events, so quiet is a small change and a short queue, not zero.
func (r *rig) settle(ctx context.Context) sampler.Snapshot {
	var last uint64
	quiet := 0
	deadline := time.Now().Add(drainLimit)
	for time.Now().Before(deadline) {
		t, err := r.api.Trace(ctx)
		if err == nil && t.EventsTotal-last <= settleNoise && t.QueueDepth <= settleDepth {
			quiet++
		} else {
			quiet = 0
		}
		last = t.EventsTotal
		if quiet >= 2 {
			break
		}
		time.Sleep(settlePoll)
	}
	return r.sampler.Snap(ctx)
}

// settleWire waits for the control plane to stop receiving trace events: the
// agent batches them once a second and resends what is not acknowledged.
func (r *rig) settleWire(ctx context.Context) {
	last := r.counts(ctx).TraceEvents
	stable := time.Now()
	deadline := time.Now().Add(wireLimit)
	for time.Now().Before(deadline) && time.Since(stable) < 3*time.Second {
		time.Sleep(500 * time.Millisecond)
		if n := r.counts(ctx).TraceEvents; n != last {
			last, stable = n, time.Now()
		}
	}
}

// loadPhase runs the trace generator at rate for d and measures the agent over
// it. idleMsPerSec is the CPU the idle agent used per second.
func (r *rig) loadPhase(ctx context.Context, rate float64, d time.Duration, idleMsPerSec float64) (lab.Load, error) {
	r.resetPeak()
	s0, c0 := r.sampler.Snap(ctx), r.counts(ctx)
	gen, err := toolJSON[lab.Gen](ctx, r.tool("traceload"), "load",
		"-rate", strconv.FormatFloat(rate, 'f', -1, 64), "-secs", strconv.FormatFloat(d.Seconds(), 'f', -1, 64))
	if err != nil {
		return lab.Load{}, err
	}
	s1 := r.settle(ctx)
	r.settleWire(ctx)
	s2, c2 := r.sampler.Snap(ctx), r.counts(ctx)

	l := lab.Load{Mix: "demo", Rate: rate, Achieved: gen.Achieved, Ops: gen.Ops, Resource: sampler.Window(s0, s1)}
	l.RSSPeakKB = s2.Mem.HWMKB
	t0, t2 := s0.Trace, s2.Trace
	l.AgentRead = t2.EventsTotal - t0.EventsTotal
	l.KernelDropped = t2.KernelDropped - t0.KernelDropped
	l.Shed = t2.KernelShed - t0.KernelShed
	l.QueueDropped = t2.QueueDropped - t0.QueueDropped
	l.DeliveryLost = t2.DeliveryLost() - t0.DeliveryLost()
	l.Produced = l.AgentRead + l.KernelDropped + l.Shed
	l.Delivered = c2.TraceEvents - c0.TraceEvents
	l.WireBytes = c2.TCPIn - c0.TCPIn
	if l.Ops > 0 {
		l.CPUUsPerOp = l.CPUMs * 1000 / float64(l.Ops)
	}
	if l.AgentRead > 0 {
		l.CPUUsPerEvent = l.CPUMs * 1000 / float64(l.AgentRead)
		l.CPUUsNet = (l.CPUMs - idleMsPerSec*l.Secs) * 1000 / float64(l.AgentRead)
	}
	if l.Delivered > 0 {
		l.WirePerEvent = float64(l.WireBytes) / float64(l.Delivered)
	}
	return l, nil
}
