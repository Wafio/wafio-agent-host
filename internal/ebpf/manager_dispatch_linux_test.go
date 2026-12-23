package ebpf

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func TestArmXDPDispatchNamesTheUnfilteredFamily(t *testing.T) {
	if w := armXDPDispatch(func(uint32, string) error { return nil }); len(w) != 0 {
		t.Fatalf("both armed: warnings %q", w)
	}
	set := map[uint32]string{}
	w := armXDPDispatch(func(slot uint32, program string) error {
		if slot == 1 {
			return errors.New("no room")
		}
		set[slot] = program
		return nil
	})
	if len(w) != 1 || !strings.Contains(w[0], "IPv6") || !strings.Contains(w[0], "no room") {
		t.Fatalf("warnings %q, want one naming IPv6 and the cause", w)
	}
	if set[0] != "wafio_xdp_v4" {
		t.Fatalf("armed %v, want the IPv4 program in slot 0", set)
	}
	m := statusTestManager()
	m.xdpUnfiltered = w
	if got := m.Status().CoverageWarnings; !strings.Contains(strings.Join(got, "\n"), w[0]) {
		t.Fatalf("status warnings %q do not name the unfiltered family", got)
	}
}

func TestRearmXDPTriesTheUnfilteredFamilyAgain(t *testing.T) {
	m := statusTestManager()
	// An object with the dispatch array and no programs: every try names both.
	m.xdpColl = &ebpf.Collection{Maps: map[string]*ebpf.Map{"wafio_xdp_progs": {}}}
	m.RearmXDP()
	if len(m.xdpUnfiltered) != 0 {
		t.Fatalf("armed already, yet tried again: %q", m.xdpUnfiltered)
	}
	m.xdpUnfiltered = []string{"from an earlier try"}
	m.RearmXDP()
	if len(m.xdpUnfiltered) != 2 {
		t.Fatalf("warnings %q, want those of a new try", m.xdpUnfiltered)
	}
}

func TestLossLogSpacesLines(t *testing.T) {
	var l lossLog
	start := time.Unix(1000, 0)
	if n, ok := l.note(start, 3); !ok || n != 3 {
		t.Fatalf("first loss: %d %t, want a line", n, ok)
	}
	for i := range 100 {
		if _, ok := l.note(start.Add(time.Duration(i)*time.Millisecond), 1); ok {
			t.Fatal("a second line within the interval")
		}
	}
	if n, ok := l.note(start.Add(perfLossLogEvery), 1); !ok || n != 101 {
		t.Fatalf("next line: %d %t, want the 101 samples since the last", n, ok)
	}
}
