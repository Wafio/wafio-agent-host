package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/wafio/wafio-agent-host/internal/benchlab/cpadmin"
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
	queuePoll   = 250 * time.Millisecond
	snapTries   = 3
)

// snap reads the agent, trying again at once when a part fails: a status call
// can time out while the agent is throttled. The error says what still failed.
func (r *rig) snap(ctx context.Context) (sampler.Snapshot, error) {
	var err error
	for range snapTries {
		var s sampler.Snapshot
		if s, err = r.sampler.Snap(ctx); err == nil {
			return s, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return sampler.Snapshot{}, err
}

// reading is a snapshot of the agent and the counts of the control plane.
func (r *rig) reading(ctx context.Context) (sampler.Snapshot, cpadmin.Counts, error) {
	s, err := r.snap(ctx)
	if err != nil {
		return s, cpadmin.Counts{}, err
	}
	c, err := r.counts(ctx)
	return s, c, err
}

// settle waits for the agent to read what is left in the ring and for its send
// queue to run down, then returns a reading. The lab's own requests make a few
// events, so quiet is a small change and a short queue, not zero.
func (r *rig) settle(ctx context.Context) (sampler.Snapshot, error) {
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
		if err == nil {
			last = t.EventsTotal
		}
		if quiet >= 2 {
			break
		}
		time.Sleep(settlePoll)
	}
	return r.snap(ctx)
}

// settleWire waits for the control plane to stop receiving what count reads
// from its counts: the agent batches events once a second and resends what is
// not acknowledged.
func (r *rig) settleWire(ctx context.Context, count func(cpadmin.Counts) uint64) error {
	c, err := r.counts(ctx)
	if err != nil {
		return err
	}
	last := count(c)
	stable := time.Now()
	deadline := time.Now().Add(wireLimit)
	for time.Now().Before(deadline) && time.Since(stable) < 3*time.Second {
		time.Sleep(500 * time.Millisecond)
		if c, err = r.counts(ctx); err != nil {
			return err
		}
		if n := count(c); n != last {
			last, stable = n, time.Now()
		}
	}
	return nil
}

// watchQueue polls the agent's send queue until the returned function is
// called, which stops it and returns the deepest reading.
func (r *rig) watchQueue(ctx context.Context) (stop func() int) {
	done, peak := make(chan struct{}), make(chan int, 1)
	go func() {
		deepest := 0
		t := time.NewTicker(queuePoll)
		defer t.Stop()
		for {
			select {
			case <-done:
				peak <- deepest
				return
			case <-t.C:
				if st, err := r.api.Trace(ctx); err == nil {
					deepest = max(deepest, st.QueueDepth)
				}
			}
		}
	}()
	return func() int { close(done); return <-peak }
}

// loadEdges are the readings that bound a load phase: before it, when the
// generator ended, when the agent had drained its ring and queue, and when the
// control plane had stopped receiving.
type loadEdges struct {
	s0, sGen, s1, s2 sampler.Snapshot
	c0, c2           cpadmin.Counts
}

// loadPhase runs the trace generator at rate for d and measures the agent over
// it. idleMsPerSec is the CPU the idle agent used per second.
func (r *rig) loadPhase(ctx context.Context, rate float64, d time.Duration, idleMsPerSec float64) (lab.Load, error) {
	r.resetPeak()
	var e loadEdges
	var err error
	if e.s0, e.c0, err = r.reading(ctx); err != nil {
		return lab.Load{}, fmt.Errorf("reading before the load: %w", err)
	}
	stop := r.watchQueue(ctx)
	gen, err := toolJSON[lab.Gen](ctx, r.tool("traceload"), "load",
		"-rate", strconv.FormatFloat(rate, 'f', -1, 64), "-secs", strconv.FormatFloat(d.Seconds(), 'f', -1, 64))
	peakDepth := stop()
	if err != nil {
		return lab.Load{}, err
	}
	if e.sGen, err = r.snap(ctx); err != nil {
		return lab.Load{}, fmt.Errorf("reading at the end of the load: %w", err)
	}
	if e.s1, err = r.settle(ctx); err != nil {
		return lab.Load{}, fmt.Errorf("reading after the drain: %w", err)
	}
	if err = r.settleWire(ctx, func(c cpadmin.Counts) uint64 { return c.TraceEvents }); err != nil {
		return lab.Load{}, fmt.Errorf("waiting for the control plane: %w", err)
	}
	if e.s2, e.c2, err = r.reading(ctx); err != nil {
		return lab.Load{}, fmt.Errorf("reading after the wire settled: %w", err)
	}
	return loadResult(rate, gen, e, peakDepth, idleMsPerSec)
}

// loadResult turns the readings of a phase into its numbers, and fails when a
// counter went backwards.
func loadResult(rate float64, gen lab.Gen, e loadEdges, peakDepth int, idleMsPerSec float64) (lab.Load, error) {
	phase, errPhase := sampler.Window(e.s0, e.sGen)
	total, errTotal := sampler.Window(e.s0, e.s1)
	l := lab.Load{
		Mix: "demo", Rate: rate, Achieved: gen.Achieved, Ops: gen.Ops, Skipped: gen.Skipped,
		PeakQueueDepth: peakDepth, DrainSecs: total.Secs - phase.Secs, Resource: phase,
	}
	l.HWMKB = e.s2.Mem.HWMKB
	var d sampler.Delta
	t0, t2 := e.s0.Trace, e.s2.Trace
	l.AgentRead = d.Of("events_total", t0.EventsTotal, t2.EventsTotal)
	l.KernelDropped = d.Of("kernel_events_dropped", t0.KernelDropped, t2.KernelDropped)
	l.Shed = d.Of("kernel_events_shed", t0.KernelShed, t2.KernelShed)
	l.QueueDropped = d.Of("queue_dropped", t0.QueueDropped, t2.QueueDropped)
	l.DeliveryLost = d.Of("delivery_lost", t0.DeliveryLost(), t2.DeliveryLost())
	l.Produced = l.AgentRead + l.KernelDropped + l.Shed
	l.Delivered = d.Of("trace events at the control plane", e.c0.TraceEvents, e.c2.TraceEvents)
	l.WireBytes = d.Of("tcp bytes at the control plane", e.c0.TCPIn, e.c2.TCPIn)
	if err := errors.Join(errPhase, errTotal, d.Err()); err != nil {
		return lab.Load{}, err
	}
	if l.Ops > 0 {
		l.CPUUsPerOp = total.CPUMs * 1000 / float64(l.Ops)
	}
	if l.AgentRead > 0 {
		l.CPUUsPerEvent = total.CPUMs * 1000 / float64(l.AgentRead)
		l.CPUUsNet = (total.CPUMs - idleMsPerSec*total.Secs) * 1000 / float64(l.AgentRead)
	}
	if l.Delivered > 0 {
		l.WirePerEvent = float64(l.WireBytes) / float64(l.Delivered)
	}
	return l, nil
}
