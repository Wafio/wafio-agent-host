package main

import (
	"context"
	"fmt"
	"strconv"
	"time"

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
// measures the agent over it.
func (r *rig) packetPhase(ctx context.Context, pc packetCase) (lab.Packet, error) {
	if err := r.pushState(ctx, pc.profile); err != nil {
		return lab.Packet{}, err
	}
	r.resetPeak()
	s0, c0 := r.sampler.Snap(ctx), r.counts(ctx)
	gen, err := toolJSON[lab.Gen](ctx, r.tool("pktload"), "send", "-peer-pid", strconv.Itoa(r.peerPID),
		"-kind", "mix", "-pps", strconv.FormatFloat(pc.pps, 'f', -1, 64),
		"-secs", strconv.FormatFloat(r.cfg.PacketSecs.Seconds(), 'f', -1, 64), "-sources", fmt.Sprint(floodSources))
	if err != nil {
		return lab.Packet{}, err
	}
	s1 := r.sampler.Snap(ctx)
	time.Sleep(3 * time.Second)
	s2, c2 := r.sampler.Snap(ctx), r.counts(ctx)
	p := lab.Packet{
		Kind: pc.label, Rate: pc.pps, Achieved: gen.Achieved, Sent: gen.Ops, Sources: floodSources,
		Resource: sampler.Window(s0, s1),
	}
	p.RSSPeakKB = s2.Mem.HWMKB
	p.PerfLost = s2.FW.PerfLost - s0.FW.PerfLost
	p.QueueDropped = s2.FW.QueueDropped - s0.FW.QueueDropped
	p.Delivered = c2.Firewall - c0.Firewall
	if gen.Ops > 0 {
		p.CPUUsPerPacket = p.CPUMs * 1000 / float64(gen.Ops)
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
