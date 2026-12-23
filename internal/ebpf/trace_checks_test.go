package ebpf

import "testing"

// A check that does not return holds its caller only shortly, and only so many
// of them are left waiting.
func TestBoundedChecks(t *testing.T) {
	var c boundedChecks
	ran := false
	if got := c.run(1, func() { ran = true }); got != checkDone || !ran {
		t.Fatalf("result=%d ran=%t", got, ran)
	}
	release := make(chan struct{})
	finished := make(chan struct{})
	hang := func() { <-release; finished <- struct{}{} }
	for i := range maxChecksPerKey {
		if got := c.run(2, hang); got != checkPending {
			t.Fatalf("hanging check %d: result=%d, want pending", i, got)
		}
	}
	if got := c.run(2, func() { t.Error("started beyond the limit of its key") }); got != checkRefused {
		t.Fatalf("result=%d, want refused", got)
	}
	if got := c.run(3, func() {}); got != checkDone {
		t.Fatalf("another process: result=%d, want done", got)
	}
	for key := range uint32(maxChecks - maxChecksPerKey) {
		c.run(100+key, hang)
	}
	if got := c.run(4, func() { t.Error("started beyond the total limit") }); got != checkRefused {
		t.Fatalf("result=%d, want refused", got)
	}
	close(release)
	for range maxChecks {
		<-finished
	}
}
