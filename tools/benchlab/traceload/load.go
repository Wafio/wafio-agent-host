package main

import (
	"time"

	"github.com/wafio/wafio-agent-host/internal/benchlab/clock"
	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
)

const (
	tick       = 5 * time.Millisecond
	maxBehind  = 0.25 // seconds of schedule the generator may fall behind
	opFailures = 50   // failed operations before the run is called broken
)

// runLoad issues operations at rate per second for d, on a schedule fixed to
// the start time so a slow tick is caught up on the next one.
func runLoad(rate float64, d time.Duration) (lab.Gen, error) {
	g := lab.Gen{Rate: rate, StartNs: clock.Now()}
	deadline := g.StartNs + d.Nanoseconds()
	var done, failed uint64
	var firstErr error
	t := time.NewTicker(tick)
	defer t.Stop()
	for now := g.StartNs; now < deadline; now = clock.Now() {
		due := uint64(float64(now-g.StartNs) / 1e9 * rate)
		if behind := float64(due-done) / rate; behind > maxBehind {
			skip := due - done - uint64(rate*tick.Seconds())
			g.Skipped += skip
			done += skip
		}
		for ; done < due; done++ {
			if err := doOp(done); err != nil {
				failed++
				if firstErr == nil {
					firstErr = err
				}
			}
		}
		<-t.C
	}
	g.EndNs = clock.Now()
	g.Ops = done - g.Skipped
	g.Achieved = float64(g.Ops) / (float64(g.EndNs-g.StartNs) / 1e9)
	if failed > opFailures {
		return g, firstErr
	}
	return g, nil
}
