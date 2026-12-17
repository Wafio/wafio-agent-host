package main

import (
	"fmt"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wafio/wafio-agent-host/internal/benchlab/clock"
	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
)

const (
	sendTick  = time.Millisecond
	maxBehind = 0.25 // seconds of schedule the sender may fall behind
)

// runSend sends spoofed packets at the host end of the pair for d, from the
// peer namespace of pid, on a schedule fixed to the start time.
func runSend(pid int, kind string, pps float64, d time.Duration, sources int) (lab.Gen, error) {
	var g lab.Gen
	err := inPeerNS(pid, func() error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
		if err != nil {
			return fmt.Errorf("raw socket: %w", err)
		}
		defer func() { _ = unix.Close(fd) }()
		g = sendLoop(fd, kind, pps, d, sources)
		return nil
	})
	return g, err
}

func sendLoop(fd int, kind string, pps float64, d time.Duration, sources int) lab.Gen {
	dst := [4]byte{198, 18, 50, 1}
	to := &unix.SockaddrInet4{Addr: dst}
	buf := make([]byte, 0, 64)
	g := lab.Gen{Rate: pps, StartNs: clock.Now()}
	deadline := g.StartNs + d.Nanoseconds()
	var sent uint64
	t := time.NewTicker(sendTick)
	defer t.Stop()
	for now := g.StartNs; now < deadline; now = clock.Now() {
		due := uint64(float64(now-g.StartNs) / 1e9 * pps)
		if float64(due-sent)/pps > maxBehind {
			skip := due - sent - uint64(pps*sendTick.Seconds())
			g.Skipped += skip
			sent += skip
		}
		for ; sent < due; sent++ {
			n := int(sent)
			pkt := build(buf, kindAt(kind, n), source(n, sources), dst, n)
			_ = unix.Sendto(fd, pkt, 0, to)
		}
		<-t.C
	}
	g.EndNs = clock.Now()
	g.Ops = sent - g.Skipped
	g.Achieved = float64(g.Ops) / (float64(g.EndNs-g.StartNs) / 1e9)
	return g
}
