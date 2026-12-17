package main

import (
	"context"
	"fmt"
	"time"

	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
	"github.com/wafio/wafio-agent-host/internal/benchlab/sampler"
)

// idlePhase measures the agent with nothing to do but its control stream.
func (r *rig) idlePhase(ctx context.Context) (lab.Resource, error) {
	r.resetPeak()
	s0, err := r.snap(ctx)
	if err != nil {
		return lab.Resource{}, err
	}
	time.Sleep(r.cfg.Idle)
	s1, err := r.snap(ctx)
	if err != nil {
		return lab.Resource{}, err
	}
	return sampler.Window(s0, s1)
}

// stepRates are the operation rates of the step-up run: coarse up to 8000, then
// 1000 apart until 16000, where the agent's capacity is expected to show.
var stepRates = []float64{2000, 4000, 8000, 9000, 10000, 11000, 12000, 13000, 14000, 15000, 16000, 24000, 32000, 48000, 64000}

// generatorShort is how far below the asked rate the generator may fall
// before the run counts as generator-bound.
const generatorShort = 0.9

// stepPhase raises the rate until the agent loses events or the generator
// cannot make the rate on the CPU it shares with the agent. The first rate at
// which the kernel sheds is recorded on the way.
func (r *rig) stepPhase(ctx context.Context, idleMsPerSec float64) lab.Step {
	st := lab.Step{Mix: "demo", Ended: "limit"}
	rates := stepRates
	if r.cfg.Quick {
		rates = rates[:3]
	}
	for _, rate := range rates {
		l, err := r.loadPhase(ctx, rate, r.cfg.StepEach, idleMsPerSec)
		if err != nil {
			st.Ended = "error: " + err.Error()
			return st
		}
		if recordStep(&st, l) {
			return st
		}
	}
	return st
}

// recordStep adds the load at one rate to the step run and reports whether the
// run ends there. Shedding is noted first, so a rate that also loses events or
// outruns the generator still shows where the kernel began to shed.
func recordStep(st *lab.Step, l lab.Load) (done bool) {
	pt := stepPoint(l)
	st.Points = append(st.Points, pt)
	if pt.Shed > 0 && st.ShedRate == 0 {
		st.ShedRate = l.Rate
	}
	switch {
	case pt.Lost() > 0:
		st.LossRate, st.Ended = l.Rate, "loss"
		return true
	case l.Achieved < generatorShort*l.Rate:
		st.Ended = "generator"
		return true
	}
	return false
}

func stepPoint(l lab.Load) lab.StepPoint {
	return lab.StepPoint{
		Rate: l.Rate, Achieved: l.Achieved, Skipped: l.Skipped, CPUPct: l.CPUPct, Read: l.AgentRead,
		KernelDropped: l.KernelDropped, QueueDropped: l.QueueDropped, DeliveryLost: l.DeliveryLost, Shed: l.Shed,
		PeakQueueDepth: l.PeakQueueDepth, NrThrottled: l.NrThrottled, ThrottledMs: l.ThrottledMs, StealMs: l.StealMs,
	}
}

// killPhase times the death of a process a Kill policy matches, once for the
// path through userspace and once for the path decided in the kernel.
func (r *rig) killPhase(ctx context.Context) (lab.Kill, error) {
	var k lab.Kill
	if err := r.pushPolicies(ctx, "kill"); err != nil {
		return k, err
	}
	defer func() { _ = r.pushPolicies(ctx, "none") }()
	var err error
	if k.Userspace, err = toolJSON[lab.Latency](ctx, r.tool("traceload"), "kill", "-kind", "userspace", "-n", fmt.Sprint(r.cfg.KillN)); err != nil {
		return k, err
	}
	k.Kernel, err = toolJSON[lab.Latency](ctx, r.tool("traceload"), "kill", "-kind", "kernel", "-n", fmt.Sprint(r.cfg.KillN))
	return k, err
}
