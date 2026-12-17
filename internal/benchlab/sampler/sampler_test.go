package sampler

import (
	"testing"

	"github.com/wafio/wafio-agent-host/internal/benchlab/proc"
)

func TestWindow(t *testing.T) {
	a := Snapshot{AtNs: 1e9, CPU: proc.CPU{User: 100, Sys: 50}}
	b := Snapshot{AtNs: 11e9, CPU: proc.CPU{User: 120, Sys: 80}, Mem: proc.Mem{RSSKB: 5000}}
	r := Window(a, b)
	if r.Secs != 10 || r.CPUMs != 500 || r.CPUPct != 5 || r.RSSKB != 5000 {
		t.Fatalf("unexpected window: %+v", r)
	}
}

func TestPeakRSS(t *testing.T) {
	s := []Snapshot{
		{AtNs: 1, Mem: proc.Mem{RSSKB: 10}},
		{AtNs: 5, Mem: proc.Mem{RSSKB: 30}},
		{AtNs: 9, Mem: proc.Mem{RSSKB: 20}},
		{AtNs: 20, Mem: proc.Mem{RSSKB: 99}},
	}
	if got := PeakRSS(s, 2, 10); got != 30 {
		t.Fatalf("PeakRSS = %d, want 30", got)
	}
	if got := PeakRSS(s, 30, 40); got != 0 {
		t.Fatalf("PeakRSS outside = %d, want 0", got)
	}
}
