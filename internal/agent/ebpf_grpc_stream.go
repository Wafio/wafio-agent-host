package agent

// ebpf_grpc_stream.go — eBPF agent gRPC stream client.
//
// Mirrors grpc_stream.go but for the eBPF/runtime-security agent rather than
// the WAF agent. Key differences:
//
//   • BundleUpdate applies host firewall and runtime security snapshots.
//   • Telemetry (metrics, events, trace, connections, …) is sent every 1 s
//     (fast path) and 3 s (slow path) as CommandAck messages with
//     command_id = "ebpf:telemetry". The server-side Stream() handler routes
//     these to application.HostTelemetryIngest for storage.
//
// This approach reuses the existing proto without schema changes:
//   CommandAck.command_id = "ebpf:telemetry"
//   CommandAck.ok        = true
//   CommandAck.error     = <JSON-encoded PushPayload>   ← data, not an error

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"
)

// ──────────────────────────────────────────────────────────────────────────────
// Global state
// ──────────────────────────────────────────────────────────────────────────────

type ebpfGRPCStreamConfig struct {
	serverAddr string
	serverName string
	certPEM    []byte
	keyPEM     []byte
	caPEM      []byte
	agentName  string
	hostname   string
	hostKey    string
}

var (
	ebpfGRPCMu  sync.Mutex
	ebpfGRPCCfg *ebpfGRPCStreamConfig

	// eBPF managers set by SetEBPFManagers; used to collect telemetry.
	ebpfGRPCEBPFMgr  *wafebpf.Manager
	ebpfGRPCTraceMgr *wafebpf.TraceManager
	// ebpfGRPCDone is closed when the reconnect loop has returned; nil
	// before StartEBPFGRPCStreamIfConfigured.
	ebpfGRPCDone chan struct{}

	// ebpfGRPCEnricher is the GeoIPEnricher used for CIDR bulk-loading when
	// geo-blocked countries change. Set via SetEBPFGeoEnricher.
	ebpfGRPCEnricher *GeoIPEnricher

	// ebpfGRPCSecDataDir is the base security-data directory for the host agent.
	// Set by SetEBPFSecurityDataDir; defaults to /etc/wafio/security-data.
	ebpfGRPCSecDataDir string

	// pushClientRef holds a reference to the PushClient (if HTTP push is also
	// active) so we can share the collectFast/collectMedium methods rather
	// than duplicating the collection logic.
	ebpfGRPCPushRef *PushClient
)

// SetEBPFManagers registers the eBPF and trace managers so the gRPC stream
// goroutine can collect telemetry. Must be called before
// StartEBPFGRPCStreamIfConfigured. Both args may be nil if only one subsystem
// is active.
func SetEBPFManagers(ebpfMgr *wafebpf.Manager, traceMgr *wafebpf.TraceManager) {
	ebpfGRPCMu.Lock()
	defer ebpfGRPCMu.Unlock()
	ebpfGRPCEBPFMgr = ebpfMgr
	ebpfGRPCTraceMgr = traceMgr
	if traceMgr != nil {
		ebpfTelemetryRetention.setTraceLoss(traceMgr.NoteDeliveryLoss)
	} else {
		ebpfTelemetryRetention.setTraceLoss(nil)
	}
}

// SetEBPFGeoEnricher registers the GeoIPEnricher so applyEBPFState can
// trigger CIDR bulk-loading when blocked countries change.
func SetEBPFGeoEnricher(e *GeoIPEnricher) {
	ebpfGRPCMu.Lock()
	defer ebpfGRPCMu.Unlock()
	ebpfGRPCEnricher = e
}

// SetEBPFSecurityDataDir configures the base security-data directory for the
// host agent. Used by reportHostSecurityDataStatus to find geoip-country.
func SetEBPFSecurityDataDir(dir string) {
	ebpfGRPCMu.Lock()
	defer ebpfGRPCMu.Unlock()
	ebpfGRPCSecDataDir = dir
}

// ebpfComponentPaths holds explicit configured paths for host-agent components.
// Same pattern as WAF agent: explicit path wins over secDataDir derivation.
var ebpfComponentPaths map[string]string

// SetEBPFComponentPaths registers the host agent's own configured file paths.
// The host agent only reports geoip-country; other components are WAF-only.
func SetEBPFComponentPaths(paths map[string]string) {
	ebpfGRPCMu.Lock()
	defer ebpfGRPCMu.Unlock()
	ebpfComponentPaths = paths
}

// SetEBPFPushClientRef optionally shares the PushClient created for HTTP push
// so gRPC can reuse its collection methods. The startup path runs only one
// transport; HTTP must not bypass retained gRPC delivery by draining first.
func SetEBPFPushClientRef(pc *PushClient) {
	ebpfGRPCMu.Lock()
	defer ebpfGRPCMu.Unlock()
	ebpfGRPCPushRef = pc
}

// ──────────────────────────────────────────────────────────────────────────────
// Public API
// ──────────────────────────────────────────────────────────────────────────────

// EnableEBPFGRPCStream arms the eBPF agent to maintain a persistent mTLS gRPC
// connection to the control plane for streaming telemetry. Must be called
// before StartEBPFGRPCStreamIfConfigured.
func EnableEBPFGRPCStream(serverAddr, serverName, certPath, keyPath, caPath, agentName, hostKey string) error {
	if serverAddr == "" {
		return fmt.Errorf("ebpf grpc: serverAddr required")
	}
	certPEM, err := os.ReadFile(certPath) //nolint:gosec // G304: certPath is the operator-configured mTLS client certificate path
	if err != nil {
		return fmt.Errorf("read client cert %s: %w", certPath, err)
	}
	keyPEM, err := os.ReadFile(keyPath) //nolint:gosec // G304: operator-configured mTLS key path
	if err != nil {
		return fmt.Errorf("read client key %s: %w", keyPath, err)
	}
	caPEM, err := os.ReadFile(caPath) //nolint:gosec // G304: operator-configured CA path
	if err != nil {
		return fmt.Errorf("read CA %s: %w", caPath, err)
	}
	host, _ := os.Hostname()
	if agentName == "" {
		agentName = host + "@ebpf"
	}
	cfg := &ebpfGRPCStreamConfig{
		serverAddr: serverAddr,
		serverName: serverName,
		certPEM:    certPEM,
		keyPEM:     keyPEM,
		caPEM:      caPEM,
		agentName:  agentName,
		hostname:   host,
		hostKey:    hostKey,
	}
	ebpfGRPCMu.Lock()
	ebpfGRPCCfg = cfg
	ebpfGRPCMu.Unlock()
	return nil
}

// StartEBPFGRPCStreamIfConfigured launches the reconnect loop if
// EnableEBPFGRPCStream was called. Returns immediately; the stream lives in
// a background goroutine that reconnects with exponential backoff on
// disconnect.
func StartEBPFGRPCStreamIfConfigured(ctx context.Context) {
	ebpfGRPCMu.Lock()
	cfg := ebpfGRPCCfg
	ebpfGRPCMu.Unlock()
	if cfg == nil {
		return
	}
	ebpfGRPCMu.Lock()
	mgr := ebpfGRPCEBPFMgr
	ebpfGRPCMu.Unlock()
	if mgr != nil {
		mgr.ExpectControlPlane()
	}
	// The host keeps its last good firewall policy across restarts: re-apply
	// it before the stream exists, control plane pinned first.
	restoreLastGoodFirewall(ctx, cfg.serverAddr)
	done := make(chan struct{})
	ebpfGRPCMu.Lock()
	ebpfGRPCDone = done
	ebpfGRPCMu.Unlock()
	go func() {
		defer close(done)
		runEBPFGRPCStream(ctx, cfg)
	}()
}

// ──────────────────────────────────────────────────────────────────────────────
// Internal reconnect loop
// ──────────────────────────────────────────────────────────────────────────────

// WaitEBPFGRPCStream waits, at most d, until the stream started by
// StartEBPFGRPCStreamIfConfigured has ended after its context did, which is
// after its last telemetry batch. Without a stream it returns at once.
func WaitEBPFGRPCStream(d time.Duration) {
	ebpfGRPCMu.Lock()
	done := ebpfGRPCDone
	ebpfGRPCMu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(d):
	}
}

func runEBPFGRPCStream(ctx context.Context, cfg *ebpfGRPCStreamConfig) {
	var backoff agentcore.ReconnectBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		err := dialAndServeEBPFStream(ctx, cfg)
		if ctx.Err() != nil {
			return
		}
		wait := backoff.Delay(time.Since(started))
		if err != nil {
			log.Printf("[ebpf-grpc] stream ended: %v (reconnect in ~%s)", err, wait)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(agentcore.Jitter(wait)):
		}
	}
}

func dialAndServeEBPFStream(ctx context.Context, cfg *ebpfGRPCStreamConfig) error {
	cert, err := tls.X509KeyPair(cfg.certPEM, cfg.keyPEM)
	if err != nil {
		return fmt.Errorf("load client keypair: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(cfg.caPEM) {
		return errors.New("append CA: invalid PEM")
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		MinVersion:   tls.VersionTLS12,
		ServerName:   cfg.serverName,
	}
	creds := grpccreds.NewTLS(tlsCfg)

	// The dataplane must know the control plane before the stream
	// exists, so egress Deny All or a blocklist can never cut it — and the
	// stream dials exactly the endpoints the dataplane passes.
	pinned := refreshControlPlaneEndpoints(ctx, cfg.serverAddr)
	if len(pinned) > 0 {
		reapplyUnrelaxed()
	}
	target, dialOpts := controlPlaneDialTarget(cfg.serverAddr, pinned)

	conn, err := grpc.NewClient(target,
		append(dialOpts, grpc.WithTransportCredentials(creds), agentcore.GRPCKeepaliveOption())...,
	)
	if err != nil {
		return fmt.Errorf("dial %s: %w", cfg.serverAddr, err)
	}
	defer func() { _ = conn.Close() }() // shutdown path; nothing left to report

	// The stream outlives ctx by its last telemetry batch (finishEBPFStream);
	// until it is up, the end of ctx ends it at once.
	streamCtx, stopStream := context.WithCancel(context.WithoutCancel(ctx))
	defer stopStream()
	stopEarly := context.AfterFunc(ctx, stopStream)
	defer stopEarly()

	client := agentv1.NewAgentControlClient(conn)
	stream, err := client.Stream(streamCtx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}

	sendMu := &sync.Mutex{}
	send := func(m *agentv1.AgentMessage) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(m)
	}

	// Send Hello — auth is host_key + mTLS cert.
	if err := send(&agentv1.AgentMessage{
		Kind: &agentv1.AgentMessage_Hello{Hello: &agentv1.Hello{
			AgentName:    cfg.agentName,
			AgentVersion: "wafio-host-agent/" + AgentVersion,
			Hostname:     cfg.hostname,
			HostKey:      cfg.hostKey,
			Features:     hostAgentFeatures(),
		}},
	}); err != nil {
		return fmt.Errorf("send hello: %w", err)
	}
	// Which firewall policy is in force before the first push: saved (last
	// good, restored at start), default, or live. Shown in bundle_status.
	if err := send(&agentv1.AgentMessage{Kind: &agentv1.AgentMessage_Ack{Ack: &agentv1.CommandAck{
		CommandId: policySourceCommandID, Ok: true, Error: policySourceJSON(),
	}}}); err != nil {
		return fmt.Errorf("send policy source: %w", err)
	}

	log.Printf("[ebpf-grpc] connected to %s as %q", cfg.serverAddr, cfg.agentName)
	// Snapshot cadence and rule-stats reports of this stream.
	demand := newTelemetryDemand()
	rules := &ruleStatsDelta{}
	// Trace forwarding filter of this stream: none until
	// the control plane sends one.
	forward := newTraceForwardFilter()
	defer forward.close()

	// Grab collector reference (shared or standalone).
	ebpfGRPCMu.Lock()
	pc := ebpfGRPCPushRef
	eMgr := ebpfGRPCEBPFMgr
	tMgr := ebpfGRPCTraceMgr
	ebpfGRPCMu.Unlock()

	// Build a throw-away PushClient for collection if we don't have a shared
	// one. This client is never used for HTTP — it's only used to drive
	// collectFast/collectMedium.
	if pc == nil {
		pc = NewPushClient("", "", eMgr, tMgr)
	}
	enrichmentCtx, enrichmentCancel := context.WithCancel(ctx)
	defer enrichmentCancel()
	pc.startEnrichment(enrichmentCtx)

	// ── Heartbeat goroutine ───────────────────────────────────────────────
	// Sends HostInfo immediately on connect, then every 30 s (includes
	// dynamic fields: uptime, memory, load avg so the dashboard stays live).
	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()
	go func() {
		hi := collectHostInfo("ebpf")
		hiJSON, _ := json.Marshal(&hi)
		_ = send(&agentv1.AgentMessage{
			Kind: &agentv1.AgentMessage_Heartbeat{Heartbeat: &agentv1.Heartbeat{
				UnixTime:     time.Now().Unix(),
				HostInfoJson: hiJSON,
			}},
		})

		hbTick := time.NewTicker(30 * time.Second)
		defer hbTick.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-hbTick.C:
				hi := collectHostInfo("ebpf")
				hiJSON, _ := json.Marshal(&hi)
				_ = send(&agentv1.AgentMessage{
					Kind: &agentv1.AgentMessage_Heartbeat{Heartbeat: &agentv1.Heartbeat{
						UnixTime:     time.Now().Unix(),
						HostInfoJson: hiJSON,
					}},
				})
			}
		}
	}()

	// ── Event telemetry (250 ms), metrics (1 s, or 30 s outside a status
	// window when the control plane asks for status on demand) ───────────
	// metrics + firewall events + trace events + enforcement log
	fastCtx, fastCancel := context.WithCancel(ctx)
	defer fastCancel()
	go func() {
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		var lastMetrics, lastBatch time.Time
		backlog := false
		for {
			select {
			case <-fastCtx.Done():
				return
			case <-tick.C:
				flushEBPFTelemetry(send, demand)
				now := time.Now()
				urgent := tMgr != nil && tMgr.TelemetryUrgent()
				full := (eMgr != nil && eMgr.PendingEvents() >= fastBatchLimit) ||
					(tMgr != nil && tMgr.QueuedEvents() >= fastBatchLimit)
				if !ebpfTelemetryBatchDue(now, lastBatch, backlog, urgent, full) {
					continue
				}
				// One batch per interval normally; while a burst keeps
				// batches full, up to ebpfTelemetryBatchesPerTick every tick,
				// as long as the control plane keeps confirming them
				// (retention capacity is the backpressure).
				// A tick that finds the retention full sends nothing and
				// keeps the backlog for the next tick.
				ran := false
				for n := 0; n < ebpfTelemetryBatchesPerTick && ebpfTelemetryRetention.hasCapacity(); n++ {
					ran = true
					payload := &PushPayload{}
					includeMetrics := n == 0 && demand.metricsDue(time.Now(), lastMetrics)
					pc.collectFastBatch(payload, includeMetrics, forward)
					if includeMetrics {
						lastMetrics = time.Now()
					}
					if payload.Metrics == nil && len(payload.Events) == 0 &&
						len(payload.TraceEvents) == 0 && len(payload.Enforcement) == 0 &&
						!payload.hasTraceForwardHits() {
						backlog = false
						break
					}
					sendEBPFTelemetry(send, demand, payload)
					backlog = payload.fullBatch()
					if !backlog {
						break
					}
				}
				if ran {
					lastBatch = now
				}
			}
		}
	}()

	// ── Slow telemetry goroutine ──────────────────────────────────────────
	// connections + bandwidth + status + trace stats + host info: at once on
	// connect, then every 3 s (30 s outside a status window when the control
	// plane asks for status on demand), and at once when a window opens or a
	// configuration bundle was applied.
	slowCtx, slowCancel := context.WithCancel(ctx)
	defer slowCancel()
	go func() {
		tick := time.NewTicker(telemetryLiveInterval)
		defer tick.Stop()
		runSlowTelemetry(slowCtx, demand, tick.C, time.Now, func(now time.Time) {
			snapshots := demand.due(now)
			payload := &PushPayload{}
			pc.collectMediumWith(payload, snapshots, rules)
			if snapshots {
				demand.sent(now)
			}
			sendEBPFTelemetry(send, demand, payload)
		})
	}()

	// ── Last batch when the agent stops ───────────────────────────────────
	if stopEarly() {
		go func() {
			select {
			case <-streamCtx.Done():
			case <-ctx.Done():
				finishEBPFStream(send, demand, pc, forward, tMgr)
				stopStream()
			}
		}()
	}

	// ── Receive loop ──────────────────────────────────────────────────────
	for {
		msg, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if w := msg.GetWelcome(); w != nil {
			log.Printf("[ebpf-grpc] welcome: agent_id=%s heartbeat=%ds",
				w.GetAgentId(), w.GetHeartbeatSeconds())
			// Report installed security-data components so the control plane can
			// display accurate status in the dashboard.
			go reportHostSecurityDataStatus(send)
			continue
		}
		if p := msg.GetPing(); p != nil {
			_ = send(&agentv1.AgentMessage{
				Kind: &agentv1.AgentMessage_Heartbeat{Heartbeat: &agentv1.Heartbeat{
					UnixTime: time.Now().Unix(),
				}},
			})
			continue
		}
		// KeyRotation is ignored for host/eBPF agents.
		if bundle := msg.GetBundle(); bundle != nil {
			if err := dispatchHostBundle(bundle, demand, forward, ebpfBundleApplier.applyBundle, send); err != nil {
				return err
			}
		}
	}
}

// dispatchHostBundle handles one BundleUpdate on the host agent's stream:
// the telemetry demand, the trace forwarding filter and telemetry receipts
// are not acked; anything else is a configuration bundle, applied and acked,
// after which the slow payload goes at once so its result (applied
// generations, bundle status, refusal code) reaches the control plane
// promptly (status on demand). An error ends the stream.
func dispatchHostBundle(bundle *agentv1.BundleUpdate, demand *telemetryDemand, forward *traceForwardFilter,
	apply func(*agentv1.BundleUpdate) error, send func(*agentv1.AgentMessage) error) error {
	switch bundle.GetCommandId() {
	case telemetryDemandCommandID:
		demand.handle(bundle.GetBundleJson(), time.Now())
		return nil
	case tracefilter.TraceForwardFilterCommandID:
		forward.handle(bundle.GetBundleJson()) // not acked: batches report the digest
		return nil
	case tracefilter.CorrelationEnforcementCommandID:
		applyCorrelationEnforcement(bundle.GetBundleJson()) // not acked: the trace status reports the chains held
		return nil
	case "ebpf:telemetry:receipt":
		var receipt struct {
			BatchID         string `json:"batch_id"`
			ProcessAccepted bool   `json:"process_accepted"`
		}
		if json.Unmarshal(bundle.GetBundleJson(), &receipt) == nil {
			ebpfTelemetryRetention.receipt(receipt.BatchID, receipt.ProcessAccepted)
		}
		return nil
	}
	// Host/eBPF agents receive BundleUpdate for two kinds of payloads:
	//   - {"trace_policies": [...]}    — enforcement policy sync
	//   - {"ebpf_state": {...}}         — desired eBPF state push
	err := apply(bundle)
	ack := &agentv1.CommandAck{CommandId: bundle.GetCommandId(), Ok: err == nil}
	if err != nil {
		ack.Error = err.Error()
	}
	if err := send(&agentv1.AgentMessage{Kind: &agentv1.AgentMessage_Ack{Ack: ack}}); err != nil {
		return fmt.Errorf("send bundle apply acknowledgement: %w", err)
	}
	demand.configApplied()
	return nil
}

// currentGeoEnricher returns the registered GeoIP enricher (nil: none).
func currentGeoEnricher() *GeoIPEnricher {
	ebpfGRPCMu.Lock()
	defer ebpfGRPCMu.Unlock()
	return ebpfGRPCEnricher
}

// collectHostInfo is agentcore.CollectHostInfo plus what only the host agent
// knows: the sshd ports and the optional firewall capabilities.
func collectHostInfo(kind string) agentcore.HostInfo {
	info := agentcore.CollectHostInfo(kind, AgentVersion)
	if kind == "ebpf" {
		info.SSHPorts = wafebpf.DetectSSHDPorts()
		info.FirewallFeatures = firewallFeatures()
	}
	return info
}

// firewallFeatures lists the optional firewall capabilities this host agent
// reports in host_info.firewall_features: "geo_allow" when its XDP object
// and GeoIP dataset can enforce geo allow mode, "allowlist_ports" when its
// XDP object matches allowlist port scopes (the loaded object decides, not
// the agent version).
func firewallFeatures() []string {
	ebpfGRPCMu.Lock()
	mgr := ebpfGRPCEBPFMgr
	enricher := ebpfGRPCEnricher
	ebpfGRPCMu.Unlock()
	if mgr == nil {
		return nil
	}
	var out []string
	if mgr.GeoAllowSupported() && enricher.HasDataset() {
		out = append(out, wafebpf.GeoFeatureAllow)
	}
	if mgr.AllowlistPortsSupported() {
		out = append(out, wafebpf.AllowlistFeaturePorts)
	}
	return out
}

// allowlistPortsSupported: the registered firewall manager's XDP object
// matches allowlist port scopes.
func allowlistPortsSupported() bool {
	ebpfGRPCMu.Lock()
	mgr := ebpfGRPCEBPFMgr
	ebpfGRPCMu.Unlock()
	return mgr != nil && mgr.AllowlistPortsSupported()
}
