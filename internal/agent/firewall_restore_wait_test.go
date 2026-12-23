//go:build unix

package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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

// Beside a lookup that has not answered, the endpoints saved with the policy are
// pinned, and DNS stays open all the same: the control plane may have moved.
func TestRestoreBesideTheLookupSeedsTheSavedEndpoints(t *testing.T) {
	t.Setenv(envFirewallStateFile, filepath.Join(t.TempDir(), "s.json"))
	saved := []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:9090")}
	provenCPEndpoint.Store(nil)
	pinnedCPEndpoints.Store(&saved)
	saveLastGoodFirewall(json.RawMessage(`{"port_policy_config":{"enabled":true,"default_ingress":"allow","default_egress":"deny"}}`), 4)
	pinnedCPEndpoints.Store(nil)
	var seeded []netip.AddrPort
	seedEndpoints = func(eps []netip.AddrPort) []netip.AddrPort { seeded = eps; return eps }
	release := make(chan struct{})
	t.Cleanup(func() {
		close(release)
		seedEndpoints = seedControlPlaneEndpoints
		provenCPEndpoint.Store(nil)
		restoredRelaxed.Store(false)
	})

	var applied string
	restoreFirewall(func() []netip.AddrPort { <-release; return nil },
		func(state json.RawMessage, _ int64) error { applied = string(state); return nil })
	if !slices.Equal(seeded, saved) {
		t.Fatalf("seeded %v, want %v", seeded, saved)
	}
	if !strings.Contains(applied, `"port":53`) || !restoredRelaxed.Load() {
		t.Fatalf("applied without DNS: %s", applied)
	}
}

// A push replaces the relaxed restore: the saved policy is not applied again.
func TestAPushEndsTheDNSRelaxation(t *testing.T) {
	t.Setenv(envFirewallStateFile, filepath.Join(t.TempDir(), "s.json"))
	restoredRelaxed.Store(true)
	t.Cleanup(func() { restoredRelaxed.Store(false) })
	if err := applyEBPFBundle([]byte(`{"ebpf_state":{}}`), 7); err != nil {
		t.Fatal(err)
	}
	if restoredRelaxed.Load() {
		t.Fatal("still marked as relaxed after a push")
	}
}

// The lookup writes new endpoints into the record while pushes save newer
// policies: a push once saved stays saved.
func TestEndpointUpdateKeepsTheNewerPolicy(t *testing.T) {
	t.Setenv(envFirewallStateFile, filepath.Join(t.TempDir(), "s.json"))
	saveLastGoodFirewall(json.RawMessage(`{}`), 1)
	stop := make(chan struct{})
	var updaters sync.WaitGroup
	for range 4 {
		updaters.Add(1)
		go func() {
			defer updaters.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
					updateSavedControlPlane([]netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), uint16(1+i%9000))})
				}
			}
		}()
	}
	defer func() { close(stop); updaters.Wait() }()
	for generation := int64(2); generation <= 150; generation++ {
		saveLastGoodFirewall(json.RawMessage(`{}`), generation)
		for range 3 {
			if rec, _, _ := loadLastGoodFirewall(); rec == nil || rec.Generation != generation {
				t.Fatalf("saved generation %d, the record now holds %+v", generation, rec)
			}
			time.Sleep(20 * time.Microsecond)
		}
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
