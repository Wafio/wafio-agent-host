package main

import (
	"context"
	"fmt"
	"time"

	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
	"github.com/wafio/wafio-agent-host/internal/benchlab/sampler"
)

// idlePhase measures the agent with nothing to do but its control stream.
func (r *rig) idlePhase(ctx context.Context) lab.Resource {
	r.resetPeak()
	s0 := r.sampler.Snap(ctx)
	time.Sleep(r.cfg.Idle)
	s1 := r.sampler.Snap(ctx)
	res := sampler.Window(s0, s1)
	res.RSSPeakKB = s1.Mem.HWMKB
	return res
}

// stepRates are the operation rates of the step-up run.
var stepRates = []float64{2000, 4000, 8000, 12000, 16000, 24000, 32000, 48000, 64000}

// generatorShort is how far below the asked rate the generator may fall
// before the run counts as generator-bound.
const generatorShort = 0.9

// stepPhase raises the rate until the agent loses events or sheds them, or
// the generator cannot make the rate on the CPU it shares with the agent.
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
		lost := l.KernelDropped + l.QueueDropped + l.DeliveryLost
		st.Points = append(st.Points, lab.StepPoint{
			Rate: rate, Achieved: l.Achieved, CPUPct: l.CPUPct, Read: l.AgentRead, Lost: lost, Shed: l.Shed,
		})
		switch {
		case lost > 0:
			st.LossRate, st.Ended = rate, "loss"
			return st
		case l.Shed > 0 && st.ShedRate == 0:
			st.ShedRate = rate
		case l.Achieved < generatorShort*rate:
			st.Ended = "generator"
			return st
		}
	}
	return st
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
