package ebpf

import (
	"sync"
	"time"
)

// A check that reads a process's files, or the files at a configured path, can
// wait for as long as that process or its file system likes. The ring readers
// hand such a check to boundedChecks and wait for it only shortly.
const (
	checkWait        = 50 * time.Millisecond // far above what a check takes
	checkWaitStalled = 2 * time.Millisecond  // after a check outlasted checkWait
	checkStallMemory = time.Second           // how long it is remembered
	maxChecks        = 64
	maxChecksPerKey  = 2 // one for each ring reader
)

type checkResult int

const (
	checkDone    checkResult = iota // it ran, and what it wrote may be read
	checkPending                    // it still runs and finishes by itself
	checkRefused                    // it did not start: too many are waiting
)

// boundedChecks runs checks beside their caller. Its zero value is ready.
type boundedChecks struct {
	mu      sync.Mutex
	running map[uint32]int // by key: a PID, or 0 for the configured paths
	total   int
	stalled time.Time // when a check last outlasted checkWait
}

func (c *boundedChecks) run(key uint32, f func()) checkResult {
	c.mu.Lock()
	if c.total >= maxChecks || c.running[key] >= maxChecksPerKey {
		c.mu.Unlock()
		return checkRefused
	}
	if c.running == nil {
		c.running = make(map[uint32]int)
	}
	c.running[key]++
	c.total++
	wait := checkWait
	if time.Since(c.stalled) < checkStallMemory {
		wait = checkWaitStalled
	}
	c.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.total--
			if c.running[key]--; c.running[key] == 0 {
				delete(c.running, key)
			}
		}()
		f()
	}()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
		return checkDone
	case <-timer.C:
		c.mu.Lock()
		defer c.mu.Unlock()
		c.stalled = time.Now()
		return checkPending
	}
}
