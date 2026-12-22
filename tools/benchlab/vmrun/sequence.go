package main

import (
	"context"
	"fmt"

	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
)

// phases runs the phases in order. A phase that fails is noted in the result
// and the run goes on, so one broken probe does not hide the other numbers.
func (r *rig) phases(ctx context.Context, res *lab.Result) {
	note := func(phase string, err error) {
		if err != nil {
			res.Notes = append(res.Notes, phase+": "+err.Error())
			emit(phase+"-failed", err.Error())
		}
	}
	if r.cfg.wants("idle") {
		var err error
		res.Idle, err = r.idlePhase(ctx)
		note("idle", err)
		emit("idle", res.Idle)
	}
	idleRate := 0.0
	if res.Idle.Secs > 0 {
		idleRate = res.Idle.CPUMs / res.Idle.Secs
	}
	if r.cfg.wants("steady") {
		var err error
		res.Steady, err = r.loadPhase(ctx, 2000, r.cfg.Steady, idleRate)
		note("steady", err)
		emit("steady", res.Steady)
	}
	if r.cfg.wants("burst") {
		var err error
		res.Burst, err = r.loadPhase(ctx, 8000, r.cfg.Burst, idleRate)
		note("burst", err)
		emit("burst", res.Burst)
	}
	if r.cfg.wants("step") {
		res.Step = r.stepPhase(ctx, idleRate)
		emit("step", res.Step)
	}
	if r.cfg.wants("kill") {
		var err error
		res.Kill, err = r.killPhase(ctx)
		note("kill", err)
		emit("kill", res.Kill)
	}
	if r.cfg.wants("packets") {
		for _, pc := range packetCases {
			p, err := r.packetPhase(ctx, pc, idleRate)
			note("packets "+pc.label, err)
			if err == nil {
				res.Packets = append(res.Packets, p)
				emit(fmt.Sprintf("packets-%.0f", pc.pps), p)
			}
		}
	}
	if r.cfg.wants("block") {
		var err error
		res.Block, err = r.blockPhase(ctx)
		note("block", err)
		emit("block", res.Block)
	}
}
