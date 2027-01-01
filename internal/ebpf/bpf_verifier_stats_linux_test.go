//go:build linux

package ebpf

import (
	"maps"
	"slices"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// verifierInsnBudget keeps each trace program at half of the verifier's 1M
// processed-instruction limit.
const verifierInsnBudget = 500_000

// firewallInsnBudget is a tenth above the highest count of the kernels in
// docs/lab.md: 548,371, wafio_tc_egress on Ubuntu 5.15.0-72. The limit is 1M.
const firewallInsnBudget = 600_000

// verifiedCounts loads object (fresh, unpinned maps; nothing attached) and
// returns how many instructions the verifier processed per program, from the
// statistics in its log: bpf_prog_info.verified_insns needs Linux 5.16. Needs
// root and WAFIO_TEST_BPF_DIR, like the other kernel tests.
func verifiedCounts(t *testing.T, object string) map[string]int {
	t.Helper()
	coll := sizedObjectCollection(t, object, MapSizes{},
		cebpf.CollectionOptions{Programs: cebpf.ProgramOptions{LogLevel: cebpf.LogLevelStats}})
	counts := make(map[string]int, len(coll.Programs))
	for name, p := range coll.Programs {
		counts[name] = processedInsns(t, p.VerifierLog)
	}
	return counts
}

// TestBPFFirewallVerifierBudget keeps the programs of wafio_xdp.o and
// wafio_tc.o under firewallInsnBudget.
func TestBPFFirewallVerifierBudget(t *testing.T) {
	for _, obj := range []string{"wafio_xdp.o", "wafio_tc.o"} {
		counts := verifiedCounts(t, obj)
		for _, name := range slices.Sorted(maps.Keys(counts)) {
			n := counts[name]
			t.Logf("%s %s: %d instructions processed", obj, name, n)
			if n > firewallInsnBudget {
				t.Errorf("%s %s: %d processed instructions, keep it under %d (limit 1,000,000)", obj, name, n, firewallInsnBudget)
			}
		}
	}
}
