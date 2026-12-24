//go:build linux

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"github.com/wafio/wafio-agent-host/internal/agent"
	"github.com/wafio/wafio-agent-host/internal/ebpf"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// streamCounter is a control plane that takes the agent's stream and counts how
// often it was opened.
type streamCounter struct {
	agentv1.UnimplementedAgentControlServer
	opened atomic.Int32
}

func (c *streamCounter) Stream(s grpc.BidiStreamingServer[agentv1.AgentMessage, agentv1.ServerMessage]) error {
	c.opened.Add(1)
	for {
		if _, err := s.Recv(); err != nil {
			return nil
		}
	}
}

// serveControlPlane serves control over mTLS on loopback and sets the agent's
// certificates and address in cfg.
func serveControlPlane(t *testing.T, dir string, cfg *agent.HostConfig, control agentv1.AgentControlServer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// One certificate that is its own authority serves both ends.
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"localhost"},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: encoded})
	cfg.GRPCClientCert, cfg.GRPCClientKey = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	cfg.GRPCCACert = cfg.GRPCClientCert
	for path, data := range map[string][]byte{cfg.GRPCClientCert: certPEM, cfg.GRPCClientKey: keyPEM} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.GRPCServer = listener.Addr().String()
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12,
	})))
	agentv1.RegisterAgentControlServer(server, control)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
}

// detachTCEgress takes the egress program off, TCX link or clsact filter.
func (l *recoveryLab) detachTCEgress() {
	l.t.Helper()
	index := uint32(l.link(l.name).Attrs().Index) //nolint:gosec // G115: an interface index
	if l.detachLinks(func(i *link.Info) bool {
		x := i.TCX()
		return x != nil && x.Ifindex == index && cebpf.AttachType(x.AttachType) == cebpf.AttachTCXEgress
	}) == 1 {
		return
	}
	filters, err := netlink.FilterList(l.link(l.name), netlink.HANDLE_MIN_EGRESS)
	if err != nil || len(filters) != 1 {
		l.t.Fatalf("egress filters: %v %v", filters, err)
	}
	if err := netlink.FilterDel(filters[0]); err != nil {
		l.t.Fatal(err)
	}
}

// The agent itself keeps its firewall. It starts it once the interface is
// there, with the saved policy, and asks the control plane for the current one;
// it puts a lost hook back, and it starts over on an interface made again.
func TestVMScenarioAgentKeepsTheFirewall(t *testing.T) {
	l := recoveryScenario(t)
	dir := t.TempDir()
	saved := filepath.Join(dir, "saved.json")
	record := `{"version":1,"generation":1,"saved_at":"2026-01-01T00:00:00Z","ebpf_state":{` +
		`"config":{"global":{"enabled":true,"enable_conntrack":true}},` +
		`"port_policy_config":{"enabled":true,"default_ingress":"allow","default_egress":"allow"},` +
		`"port_policies":[{"port":7777,"proto":"tcp","direction":"ingress","action":"drop"}]}}`
	if err := os.WriteFile(saved, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WAFIO_FIREWALL_STATE_FILE", saved)
	cfg := agent.HostConfig{
		EBPFEnabled: true, EBPFInterface: l.name, EBPFPinPath: l.cfg.PinPath,
		EBPFXDPObject: l.cfg.XDPObjectPath, EBPFTCObject: l.cfg.TCObjectPath,
		ListenAddr: "127.0.0.1:18399", LocalAPITokenFile: filepath.Join(dir, "token"), AgentName: "lab",
	}
	cp := &streamCounter{}
	serveControlPlane(t, dir, &cfg, cp)

	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- agent.RunHost(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("agent: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("the agent did not end")
		}
	})

	get := func(path string) []byte {
		token, _ := os.ReadFile(cfg.LocalAPITokenFile)
		req, err := http.NewRequest(http.MethodGet, "http://"+cfg.ListenAddr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil // not listening yet
		}
		defer func() { _ = res.Body.Close() }()
		body, _ := io.ReadAll(res.Body)
		return body
	}
	var st ebpf.Status
	wait := func(what string, done func() bool) {
		t.Helper()
		for end := time.Now().Add(40 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			st = ebpf.Status{}
			if json.Unmarshal(get("/api/ebpf/status"), &st) == nil && done() {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%s: not within 40 s; status %+v, %d streams", what, st, cp.opened.Load())
			}
		}
	}
	hooked := func() bool { return st.Running && st.XDPAttached && st.TCIngress && st.TCEgress && st.DownReason == "" }

	wait("waiting for the interface", func() bool {
		return !st.Running && strings.Contains(st.DownReason, l.name) && !st.NextRetryAt.IsZero() && cp.opened.Load() == 1
	})
	l.add(1500)
	wait("late start", hooked)
	wait("current policy asked for after the late start", func() bool { return cp.opened.Load() == 2 })
	if rules := get("/api/ebpf/port-policies"); !strings.Contains(string(rules), "7777") {
		t.Fatalf("the saved policy is not in place: %s", rules)
	}

	l.detachXDP()
	wait("XDP put back", func() bool { return hooked() && l.xdpProgram(l.name) != 0 && cp.opened.Load() == 3 })

	l.detachTCEgress()
	time.Sleep(12 * time.Second) // two checks
	wait("TC egress put back", hooked)
	if n := cp.opened.Load(); n != 3 {
		t.Fatalf("a lost TC hook opened the stream again: %d streams", n)
	}

	l.remove()
	l.add(1500)
	index := l.link(l.name).Attrs().Index
	wait("start on the new interface", func() bool { return hooked() && st.InterfaceIdx == index && l.xdpProgram(l.name) != 0 })
	// The saved policy is in place once the current one is asked for.
	wait("current policy asked for on the new interface", func() bool { return cp.opened.Load() == 4 })
	if rules := get("/api/ebpf/port-policies"); !strings.Contains(string(rules), "7777") {
		t.Fatalf("the saved policy is not in place on the new interface: %s", rules)
	}
}
