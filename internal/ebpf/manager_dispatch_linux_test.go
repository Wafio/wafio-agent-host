package ebpf

import (
	"errors"
	"strings"
	"testing"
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
