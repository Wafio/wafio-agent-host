package agent

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The saved policy comes back once at start, with a gRPC stream that can be set
// up and with one that cannot.
func TestStartRestoresTheSavedPolicyWithoutTheStream(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert")
	if err := os.WriteFile(cert, []byte("none"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envFirewallStateFile, filepath.Join(dir, "saved.json"))
	saveLastGoodFirewall([]byte(`{}`), 4)
	var logs strings.Builder
	log.SetOutput(&logs)
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
		currentPolicySource.Store(nil)
		ebpfGRPCMu.Lock()
		ebpfGRPCCfg, ebpfGRPCDone = nil, nil
		ebpfGRPCMu.Unlock()
	})

	for name, path := range map[string]string{"certificate unreadable": filepath.Join(dir, "missing"), "certificate read": cert} {
		currentPolicySource.Store(nil)
		logs.Reset()
		ctx, cancel := context.WithCancel(context.Background())
		startHostTelemetry(ctx, HostConfig{
			GRPCServer: "192.0.2.1:9090", GRPCClientCert: path, GRPCClientKey: path, GRPCCACert: path,
		}, nil, nil)
		cancel()
		WaitEBPFGRPCStream(5 * time.Second)
		if n := strings.Count(logs.String(), "last good firewall policy restored"); n != 1 {
			t.Errorf("%s: restored %d times:\n%s", name, n, logs.String())
		}
		if got := policySourceJSON(); !strings.Contains(got, `"source":"saved"`) {
			t.Errorf("%s: policy source %s", name, got)
		}
		ebpfGRPCMu.Lock()
		ebpfGRPCCfg, ebpfGRPCDone = nil, nil
		ebpfGRPCMu.Unlock()
	}
}
