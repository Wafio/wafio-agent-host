package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/wafio/wafio-agent-host/internal/benchlab/cpadmin"
	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
	"github.com/wafio/wafio-agent-host/internal/benchlab/sampler"
)

const floodSources = 256

// packetCase is one packet load: the firewall profile pushed first, and the
// rate. The kinds are SYN, UDP and ACK in turn, from many sources.
type packetCase struct {
	label   string
	profile string
	pps     float64
}

var packetCases = []packetCase{
	{"pass, monitor only", cpadmin.ProfileDefault, 10000},
	{"pass, enforcing", cpadmin.ProfileEnforce, 10000},
	{"drop above per-source limits", cpadmin.ProfileFlood, 50000},
}

// packetPhase pushes the profile, sends the load from the peer namespace and
// measures the agent over it. The per-packet CPU runs until the control plane
// stopped receiving events, less what the idle agent uses over that time.
func (r *rig) packetPhase(ctx context.Context, pc packetCase, idleMsPerSec float64) (lab.Packet, error) {
	if err := r.pushState(ctx, pc.profile); err != nil {
		return lab.Packet{}, err
	}
	r.resetPeak()
	s0, c0, err := r.reading(ctx)
	if err != nil {
		return lab.Packet{}, fmt.Errorf("reading before the load: %w", err)
	}
	gen, err := toolJSON[lab.Gen](ctx, r.tool("pktload"), "send", "-peer-pid", strconv.Itoa(r.peerPID),
		"-kind", "mix", "-pps", strconv.FormatFloat(pc.pps, 'f', -1, 64),
		"-secs", strconv.FormatFloat(r.cfg.PacketSecs.Seconds(), 'f', -1, 64), "-sources", fmt.Sprint(floodSources))
	if err != nil {
		return lab.Packet{}, err
	}
	s1, err := r.snap(ctx)
	if err != nil {
		return lab.Packet{}, fmt.Errorf("reading at the end of the load: %w", err)
	}
	if err = r.settleWire(ctx, func(c cpadmin.Counts) uint64 { return c.Firewall }); err != nil {
		return lab.Packet{}, fmt.Errorf("waiting for the control plane: %w", err)
	}
	s2, c2, err := r.reading(ctx)
	if err != nil {
		return lab.Packet{}, fmt.Errorf("reading after the wire settled: %w", err)
	}
	phase, errPhase := sampler.Window(s0, s1)
	total, errTotal := sampler.Window(s0, s2)
	p := lab.Packet{Kind: pc.label, Rate: pc.pps, Achieved: gen.Achieved, Sent: gen.Ops, Sources: floodSources, Resource: phase}
	p.HWMKB = s2.Mem.HWMKB
	var d sampler.Delta
	p.PerfLost = d.Of("perf_lost_samples", s0.FW.PerfLost, s2.FW.PerfLost)
	p.QueueDropped = d.Of("queue_dropped", s0.FW.QueueDropped, s2.FW.QueueDropped)
	p.Delivered = d.Of("firewall events at the control plane", c0.Firewall, c2.Firewall)
	if err := errors.Join(errPhase, errTotal, d.Err()); err != nil {
		return lab.Packet{}, err
	}
	if gen.Ops > 0 {
		p.CPUUsPerPacket = (total.CPUMs - idleMsPerSec*total.Secs) * 1000 / float64(gen.Ops)
	}
	return p, nil
}

// blockPhase times blocks handed to the agent over the two userspace paths,
// under a profile that drops and that no probe reaches a limit of.
func (r *rig) blockPhase(ctx context.Context) (lab.Block, error) {
	var b lab.Block
	if err := r.pushState(ctx, cpadmin.ProfileEnforce); err != nil {
		return b, err
	}
	args := func(via string, first int) []string {
		return []string{"block", "-peer-pid", strconv.Itoa(r.peerPID), "-via", via, "-n", fmt.Sprint(r.cfg.BlockN), "-first", fmt.Sprint(first),
			"-api", apiURL, "-token-file", r.path("token"), "-cp", adminURL}
	}
	var err error
	if b.Jail, err = toolJSON[lab.BlockPath](ctx, r.tool("pktload"), args("jail", 0)...); err != nil {
		return b, err
	}
	b.CP, err = toolJSON[lab.BlockPath](ctx, r.tool("pktload"), args("cp", r.cfg.BlockN)...)
	return b, err
}
