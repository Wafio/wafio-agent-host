package sampler

import (
	"strings"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/benchlab/proc"
)

func TestWindow(t *testing.T) {
	a := Snapshot{AtNs: 1e9, CPU: proc.CPU{User: 100, Sys: 50}}
	b := Snapshot{AtNs: 11e9, CPU: proc.CPU{User: 120, Sys: 80}, Mem: proc.Mem{RSSKB: 5000}}
	r, err := Window(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if r.Secs != 10 || r.CPUMs != 500 || r.CPUPct != 5 || r.RSSKB != 5000 {
		t.Fatalf("unexpected window: %+v", r)
	}
}

// A counter that fell is an error, not a difference of about 1.8e19.
func TestWindowRefusesCountersThatFell(t *testing.T) {
	a := Snapshot{AtNs: 1e9, CPU: proc.CPU{User: 100}, Cgroup: proc.Cgroup{NrThrottled: 9}}
	b := Snapshot{AtNs: 2e9, CPU: proc.CPU{User: 90}, Cgroup: proc.Cgroup{NrThrottled: 3}}
	r, err := Window(a, b)
	if err == nil || !strings.Contains(err.Error(), "cpu ticks went from 100 to 90") || !strings.Contains(err.Error(), "throttled periods") {
		t.Fatalf("error = %v", err)
	}
	if r.CPUMs != 0 || r.NrThrottled != 0 {
		t.Fatalf("a counter that fell gave %+v", r)
	}
}

func TestDelta(t *testing.T) {
	var d Delta
	if got := d.Of("grows", 5, 9); got != 4 {
		t.Fatalf("Of = %d, want 4", got)
	}
	if d.Err() != nil {
		t.Fatalf("Err = %v after a counter that grew", d.Err())
	}
	if got := d.Of("falls", 9, 5); got != 0 || d.Err() == nil {
		t.Fatalf("Of = %d, Err = %v for a counter that fell", got, d.Err())
	}
}
