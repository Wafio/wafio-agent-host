//go:build unix

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

type pinRecorder struct{ pinned []netip.AddrPort }

func (r *pinRecorder) SetControlPlaneEndpoints(eps []netip.AddrPort) error {
	r.pinned = slices.Clone(eps)
	return nil
}

func resetPushFallback(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		pushFallbackServer.Store(nil)
		pushEndpoints.Store(nil)
		besideEndpoints.Store(nil)
		restoredRelaxed.Store(false)
	})
}

// The push server is pinned beside the gRPC endpoint, keeps its last address
// while DNS does not answer, and follows a new one.
func TestPinPushServer(t *testing.T) {
	resetPushFallback(t)
	dns := map[string]string{"cp.test": "192.0.2.1"}
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if ip, ok := dns[host]; ok {
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		}
		return nil, errors.New("no answer")
	}
	var r pinRecorder
	check := func(step string, want ...string) {
		t.Helper()
		pinPushServer(context.Background(), &r, "push.test:443", "cp.test:9090", lookup)
		var got []string
		for _, ep := range r.pinned {
			got = append(got, ep.String())
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: pinned %v, want %v", step, got, want)
		}
	}
	name := "push.test:443"
	pushFallbackServer.Store(&name)

	check("push server not resolved", "192.0.2.1:9090")
	dns["push.test"] = "198.51.100.1"
	check("late answer", "198.51.100.1:443", "192.0.2.1:9090")
	delete(dns, "push.test")
	check("no answer", "198.51.100.1:443", "192.0.2.1:9090")
	dns["push.test"] = "198.51.100.2"
	check("new address", "198.51.100.2:443", "192.0.2.1:9090")
	delete(dns, "cp.test")
	check("no answer for the gRPC endpoint", "198.51.100.2:443", "192.0.2.1:9090")
}

// A push server given by name keeps DNS open under egress Deny All, also after
// a push got through; one given by address does not need it.
func TestRestoreKeepsDNSOpenForANamedPushServer(t *testing.T) {
	resetPushFallback(t)
	t.Setenv(envFirewallStateFile, filepath.Join(t.TempDir(), "s.json"))
	saveLastGoodFirewall(json.RawMessage(`{"port_policy_config":{"enabled":true,"default_ingress":"allow","default_egress":"deny"}}`), 4)
	for server, open := range map[string]bool{"push.test:443": true, "198.51.100.1:443": false} {
		restoredRelaxed.Store(false)
		pushFallbackServer.Store(&server)
		var applied string
		restoreFirewall(func() []netip.AddrPort { return []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:443")} },
			func(state json.RawMessage, _ int64) error { applied = string(state); return nil })
		if got := strings.Contains(applied, `"port":53`); got != open || restoredRelaxed.Load() != open {
			t.Fatalf("%s: DNS open %t, want %t: %s", server, got, open, applied)
		}
		reapplyUnrelaxed()
		if restoredRelaxed.Load() != open {
			t.Fatalf("%s: DNS open %t after the push, want %t", server, restoredRelaxed.Load(), open)
		}
	}
}

// A certificate that cannot be read makes the push server the control plane;
// a stream that can be set up does not.
func TestPushStandsInForTheStream(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	t.Setenv(envFirewallStateFile, filepath.Join(dir, "saved.json"))
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	// The push server is in place before the saved policy is restored: the
	// restore asks for the saved endpoints as there is no dataplane here.
	saveLastGoodFirewall(json.RawMessage(`{}`), 1)
	var standing bool
	seed := seedEndpoints
	t.Cleanup(func() { seedEndpoints = seed })
	seedEndpoints = func([]netip.AddrPort) []netip.AddrPort {
		standing = pushFallbackServer.Load() != nil
		return nil
	}
	for _, grpcServer := range []string{"192.0.2.1:9090", ""} {
		standing = false
		resetPushFallback(t)
		pushFallbackServer.Store(nil)
		cfg := HostConfig{ServerURL: srv.URL, HostKey: "wafh_x", EBPFEnabled: true,
			GRPCServer: grpcServer, GRPCClientCert: missing, GRPCClientKey: missing, GRPCCACert: missing}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		startHostTelemetry(ctx, cfg, nil, nil)
		got := ""
		if p := pushFallbackServer.Load(); p != nil {
			got = *p
		}
		want := ""
		if grpcServer != "" {
			want = strings.TrimPrefix(srv.URL, "http://")
		}
		if got != want {
			t.Errorf("gRPC server %q: push stands in for %q, want %q", grpcServer, got, want)
		}
		if standing != (want != "") {
			t.Errorf("gRPC server %q: restored with the push server standing in: %t", grpcServer, standing)
		}
	}
}

// Only a connection to the push server itself goes to the pinned addresses.
func TestPushDialerLeavesOtherAddresses(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	dial := pushDialer("push.test:443", "192.0.2.1:9090")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

// A new connection to the push server goes to the pinned address, also while
// its name does not resolve.
func TestPushDialsThePinnedServer(t *testing.T) {
	resetPushFallback(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	SetEBPFManagers(wafebpf.NewManager(wafebpf.ManagerConfig{}, nil), nil)
	t.Cleanup(func() { SetEBPFManagers(nil, nil) })
	const server = "https://push.invalid"
	pc := NewPushClient(server, "", nil, nil)
	pushStandsInForStream(pc, HostConfig{ServerURL: server, GRPCServer: "192.0.2.1:9090"})
	pushEndpoints.Store(&[]netip.AddrPort{netip.MustParseAddrPort(l.Addr().String())})

	dial := pc.httpClient.Transport.(*http.Transport).DialContext
	if dial == nil {
		t.Fatal("no dialer of the pinned address")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp", "push.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

// A push that gets through closes DNS again where the restore opened it.
func TestAPushThatGetsThroughClosesDNSAgain(t *testing.T) {
	resetPushFallback(t)
	t.Setenv(envFirewallStateFile, filepath.Join(t.TempDir(), "s.json"))
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	restoredRelaxed.Store(true)
	NewPushClient(srv.URL, "", nil, nil).send(context.Background(), &PushPayload{})
	if restoredRelaxed.Load() {
		t.Fatal("DNS is still open after a push got through")
	}
}
