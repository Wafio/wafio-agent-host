//go:build unix

package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// A control-plane lookup that does not answer does not hold the saved policy
// back. Egress Deny All then leaves DNS open, so that the answer can arrive.
func TestRestoreDoesNotWaitForTheControlPlaneLookup(t *testing.T) {
	t.Setenv(envFirewallStateFile, filepath.Join(t.TempDir(), "s.json"))
	t.Cleanup(func() { restoredRelaxed.Store(false) })
	saved := `{"port_policy_config":{"enabled":true,"default_ingress":"allow","default_egress":"deny"}}`
	saveLastGoodFirewall(json.RawMessage(saved), 4)
	var applied string
	apply := func(state json.RawMessage, _ int64) error { applied = string(state); return nil }

	release, done := make(chan struct{}), make(chan struct{})
	defer close(release)
	go func() {
		defer close(done)
		restoreFirewall(func() []netip.AddrPort { <-release; return nil }, apply)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the restore waits for the lookup")
	}
	if !strings.Contains(applied, `"port":53`) || !restoredRelaxed.Load() {
		t.Fatalf("applied beside the lookup without DNS: %s", applied)
	}

	// An answered lookup: the policy as saved.
	restoredRelaxed.Store(false)
	restoreFirewall(func() []netip.AddrPort { return []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:9090")} }, apply)
	if applied != saved || restoredRelaxed.Load() {
		t.Fatalf("applied after the lookup answered: %s", applied)
	}
}

// The dial re-applies a relaxed policy as saved also when its certificate
// cannot be read.
func TestDialLiftsTheDNSRelaxationWithoutCredentials(t *testing.T) {
	t.Setenv(envFirewallStateFile, filepath.Join(t.TempDir(), "s.json"))
	saveLastGoodFirewall(json.RawMessage(`{}`), 1)
	old := ebpfGRPCEBPFMgr
	ebpfGRPCEBPFMgr = wafebpf.NewManager(wafebpf.ManagerConfig{}, nil)
	seeds := []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:9090")}
	pinnedCPEndpoints.Store(&seeds)
	restoredRelaxed.Store(true)
	t.Cleanup(func() {
		ebpfGRPCEBPFMgr = old
		pinnedCPEndpoints.Store(nil)
		restoredRelaxed.Store(false)
	})

	err := dialAndServeEBPFStream(context.Background(), &ebpfGRPCStreamConfig{serverAddr: "cp.invalid:9090"})
	if err == nil {
		t.Fatal("dialled without a certificate")
	}
	if restoredRelaxed.Load() {
		t.Fatal("DNS stays open: the saved policy was not re-applied")
	}
}
