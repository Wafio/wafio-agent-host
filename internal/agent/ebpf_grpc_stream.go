package agent

// gRPC stream client of the host agent. It applies host firewall and runtime
// security bundles and sends telemetry as CommandAck "ebpf:telemetry:v2" (see
// sendEBPFTelemetry and telemetryAck for the payload and gzip rules).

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
	"sync/atomic"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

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
// EnableEBPFGRPCStream was called. The stream lives in a background goroutine
// that reconnects with exponential backoff on disconnect.
func StartEBPFGRPCStreamIfConfigured(ctx context.Context) {
	cfg := streamConfig()
	if cfg == nil {
		return
	}
	done := make(chan struct{})
	ebpfGRPCMu.Lock()
	ebpfGRPCDone = done
	ebpfGRPCMu.Unlock()
	go func() {
		defer close(done)
		runEBPFGRPCStream(ctx, cfg)
	}()
}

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

// streamConfig is the gRPC stream set up by EnableEBPFGRPCStream, nil without.
func streamConfig() *ebpfGRPCStreamConfig {
	ebpfGRPCMu.Lock()
	defer ebpfGRPCMu.Unlock()
	return ebpfGRPCCfg
}

// runningFirewall is the firewall manager while it runs, nil otherwise.
func runningFirewall() *wafebpf.Manager {
	ebpfGRPCMu.Lock()
	mgr := ebpfGRPCEBPFMgr
	ebpfGRPCMu.Unlock()
	if mgr == nil || !mgr.IsRunning() {
		return nil
	}
	return mgr
}

// RestoreHostFirewall gives a firewall that has just started what it held
// before: the saved policy, with the control plane pinned first, and the
// connections the host forwards. It runs once a start, before the stream to the
// control plane and whether or not one can be set up. serverAddr is the gRPC
// address of the control plane, "" without one; mgr is nil when the firewall is
// off and not running when it did not start. SetEBPFManagers comes first.
func RestoreHostFirewall(ctx context.Context, serverAddr string, mgr *wafebpf.Manager) {
	if serverAddr != "" {
		hostControlPlane.Store(&serverAddr)
		if mgr != nil {
			mgr.ExpectControlPlane()
		}
		if mgr == nil || mgr.IsRunning() {
			restoreLastGoodFirewall(ctx, serverAddr)
		}
	}
	if mgr != nil {
		mgr.TakeOverForwarded(ctx)
	}
}

// ebpfGRPCResync ends the stream so that it connects again: the control plane
// sends the current policy and trace set on every connect.
var ebpfGRPCResync = make(chan struct{}, 1)

func resyncEBPFGRPCStream() {
	select {
	case ebpfGRPCResync <- struct{}{}:
	default:
	}
}

// stopOnResync ends a stream when a resync is asked for. A stream that opens
// now is already the one a request from before asks for.
func stopOnResync(streamCtx context.Context, stop context.CancelFunc) (asked func() bool) {
	select {
	case <-ebpfGRPCResync:
	default:
	}
	var resync atomic.Bool
	go func() {
		select {
		case <-ebpfGRPCResync:
			resync.Store(true)
			stop()
		case <-streamCtx.Done():
		}
	}()
	return resync.Load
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
	// The dataplane must know the control plane before the stream
	// exists, so egress Deny All or a blocklist can never cut it, and the
	// stream dials exactly the endpoints the dataplane passes.
	pinned := refreshControlPlaneEndpoints(ctx, cfg.serverAddr)
	if len(pinned) > 0 {
		reapplyUnrelaxed()
	}
	// After the pinning, which a certificate that cannot be read must not stop.
	creds, err := ebpfStreamCredentials(cfg)
	if err != nil {
		return err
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
	resynced := stopOnResync(streamCtx, stopStream)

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

	if err := sendEBPFHandshake(send, cfg); err != nil {
		return err
	}

	log.Printf("[ebpf-grpc] connected to %s as %q", cfg.serverAddr, cfg.agentName)
	// Snapshot cadence and rule-stats reports of this stream.
	demand := newTelemetryDemand()
	rules := &ruleStatsDelta{}
	// Trace forwarding filter of this stream: none until
	// the control plane sends one.
	forward := newTraceForwardFilter()
	defer forward.close()

	pc, eMgr, tMgr := streamCollectors()
	// The hook comes off before carryOver: a decision after it would leave
	// hits that no stream reports.
	defer func() {
		if tMgr != nil {
			tMgr.SetTraceAdmit(nil)
		}
		forward.carryOver()
	}()
	enrichmentCtx, enrichmentCancel := context.WithCancel(ctx)
	defer enrichmentCancel()
	pc.startEnrichment(enrichmentCtx)
	if tMgr != nil {
		// Decide trace events before they are queued while the queue is long;
		// undone with the stream, so the events of a gap wait undecided.
		tMgr.SetTraceAdmit(pc.admitTrace(forward))
	}

	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()
	go runHostInfoHeartbeat(hbCtx, send)

	fastCtx, fastCancel := context.WithCancel(ctx)
	defer fastCancel()
	fast := &fastTelemetryLoop{send: send, demand: demand, pc: pc, forward: forward, eMgr: eMgr, tMgr: tMgr}
	go fast.run(fastCtx)

	slowCtx, slowCancel := context.WithCancel(ctx)
	defer slowCancel()
	go runSlowEBPFTelemetry(slowCtx, send, demand, pc, rules)

	// Last batch when the agent stops.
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

	if err := receiveEBPFStream(stream, demand, forward, send); !resynced() {
		return err
	}
	log.Printf("[ebpf-grpc] connecting again for the current policy")
	return nil
}

// ebpfStreamCredentials builds the mTLS client credentials of the stream.
func ebpfStreamCredentials(cfg *ebpfGRPCStreamConfig) (grpccreds.TransportCredentials, error) {
	cert, err := tls.X509KeyPair(cfg.certPEM, cfg.keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(cfg.caPEM) {
		return nil, errors.New("append CA: invalid PEM")
	}
	return grpccreds.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		MinVersion:   tls.VersionTLS12,
		ServerName:   cfg.serverName,
	}), nil
}

// sendEBPFHandshake sends what opens the stream: the Hello (auth is host_key
// plus the mTLS certificate) and the source of the firewall policy in force.
func sendEBPFHandshake(send func(*agentv1.AgentMessage) error, cfg *ebpfGRPCStreamConfig) error {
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
	return nil
}

// streamCollectors returns the push client and the managers telemetry is read
// from. Without a push client shared with HTTP push it builds one that only
// drives collectFastBatch and collectMediumWith and never sends over HTTP.
func streamCollectors() (*PushClient, *wafebpf.Manager, *wafebpf.TraceManager) {
	ebpfGRPCMu.Lock()
	pc := ebpfGRPCPushRef
	eMgr := ebpfGRPCEBPFMgr
	tMgr := ebpfGRPCTraceMgr
	ebpfGRPCMu.Unlock()
	if pc == nil {
		pc = NewPushClient("", "", eMgr, tMgr)
	}
	return pc, eMgr, tMgr
}

// runHostInfoHeartbeat sends HostInfo at once, then every 30 s, with its
// dynamic fields (uptime, memory, load average) so the dashboard stays live.
func runHostInfoHeartbeat(ctx context.Context, send func(*agentv1.AgentMessage) error) {
	sendHostInfoHeartbeat(send)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			sendHostInfoHeartbeat(send)
		}
	}
}

func sendHostInfoHeartbeat(send func(*agentv1.AgentMessage) error) {
	hi := collectHostInfo("ebpf")
	hiJSON, _ := json.Marshal(&hi)
	_ = send(&agentv1.AgentMessage{
		Kind: &agentv1.AgentMessage_Heartbeat{Heartbeat: &agentv1.Heartbeat{
			UnixTime:     time.Now().Unix(),
			HostInfoJson: hiJSON,
		}},
	})
}

// fastTelemetryLoop sends metrics, firewall events, trace events and the
// enforcement log every 250 ms tick: metrics every second (every 30 s outside
// a status window when the control plane asks for status on demand), events in
// batches (see ebpfTelemetryBatchDue).
type fastTelemetryLoop struct {
	send    func(*agentv1.AgentMessage) error
	demand  *telemetryDemand
	pc      *PushClient
	forward *traceForwardFilter
	eMgr    *wafebpf.Manager
	tMgr    *wafebpf.TraceManager

	lastMetrics time.Time
	lastBatch   time.Time
	backlog     bool
}

func (f *fastTelemetryLoop) run(ctx context.Context) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			f.tick()
		}
	}
}

func (f *fastTelemetryLoop) tick() {
	flushEBPFTelemetry(f.send, f.demand)
	now := time.Now()
	urgent := f.tMgr != nil && f.tMgr.TelemetryUrgent()
	full := (f.eMgr != nil && f.eMgr.PendingEvents() >= fastBatchLimit) ||
		(f.tMgr != nil && f.tMgr.QueuedEvents() >= fastBatchLimit)
	if !ebpfTelemetryBatchDue(now, f.lastBatch, f.backlog, urgent, full) {
		return
	}
	if f.sendBatches() {
		f.lastBatch = now
	}
}

// sendBatches sends one batch normally; while a burst keeps batches full, up
// to ebpfTelemetryBatchesPerTick, as long as the control plane keeps
// confirming them (retention capacity is the backpressure). A tick that finds
// the retention full sends nothing, keeps the backlog for the next tick and
// reports false.
func (f *fastTelemetryLoop) sendBatches() (ran bool) {
	for n := 0; n < ebpfTelemetryBatchesPerTick && ebpfTelemetryRetention.hasCapacity(); n++ {
		ran = true
		payload := &PushPayload{}
		includeMetrics := n == 0 && f.demand.metricsDue(time.Now(), f.lastMetrics)
		f.pc.collectFastBatch(payload, includeMetrics, f.forward)
		if includeMetrics {
			f.lastMetrics = time.Now()
		}
		if payload.Metrics == nil && len(payload.Events) == 0 &&
			len(payload.TraceEvents) == 0 && len(payload.Enforcement) == 0 &&
			!payload.hasTraceForwardHits() {
			f.backlog = false
			break
		}
		sendEBPFTelemetry(f.send, f.demand, payload)
		f.backlog = payload.fullBatch()
		if !f.backlog {
			break
		}
	}
	return ran
}

// runSlowEBPFTelemetry sends connections, bandwidth, status, trace stats and
// host info: at once on connect, then every 3 s (30 s outside a status window
// when the control plane asks for status on demand), and at once when a window
// opens or a configuration bundle was applied.
func runSlowEBPFTelemetry(ctx context.Context, send func(*agentv1.AgentMessage) error, demand *telemetryDemand, pc *PushClient, rules *ruleStatsDelta) {
	tick := time.NewTicker(telemetryLiveInterval)
	defer tick.Stop()
	runSlowTelemetry(ctx, demand, tick.C, time.Now, func(now time.Time) {
		snapshots := demand.due(now)
		payload := &PushPayload{}
		pc.collectMediumWith(payload, snapshots, rules)
		if snapshots {
			demand.sent(now)
		}
		sendEBPFTelemetry(send, demand, payload)
	})
}

// receiveEBPFStream serves the messages of the control plane until the stream
// ends: nil on a clean close, the error otherwise.
func receiveEBPFStream(stream agentv1.AgentControl_StreamClient, demand *telemetryDemand, forward *traceForwardFilter,
	send func(*agentv1.AgentMessage) error) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if w := msg.GetWelcome(); w != nil {
			// The welcome is the first thing only the real control plane can
			// have sent: its address is proven.
			if p, ok := peer.FromContext(stream.Context()); ok {
				markControlPlaneProven(p.Addr)
			}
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
	//   - {"trace_policies": [...]}:      enforcement policy sync, with
	//     "kill_blocking" beside it once somebody chose
	//   - {"ebpf_state": {...}}:          desired eBPF state push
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
		info.SSHPorts = reportedSSHPorts()
		info.FirewallFeatures = firewallFeatures()
	}
	return info
}

func reportedSSHPorts() []uint16 {
	mgr := runningFirewall()
	if mgr == nil {
		return wafebpf.DetectSSHDPorts()
	}
	return mgr.ReportedSSHPorts()
}

// firewallFeatures lists the optional firewall capabilities this host agent
// reports in host_info.firewall_features: "geo_allow" when its XDP object
// and GeoIP dataset can enforce geo allow mode, "allowlist_ports" when its
// XDP object matches allowlist port scopes, "other_protocols" when both objects
// apply the mode for protocols without ports, "control_plane_egress" when its TC
// object can limit the control plane to the agents (the loaded object decides, not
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
	if mgr.OtherProtocolsSupported() {
		out = append(out, hostpolicy.PortPolicyFeatureOtherProtocols)
	}
	if mgr.ControlPlaneEgressSupported() {
		out = append(out, hostpolicy.PortPolicyFeatureControlPlaneEgress)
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
