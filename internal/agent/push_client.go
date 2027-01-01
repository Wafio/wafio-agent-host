package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// PushClient posts the agent's telemetry as one batch to
// /api/internal/host/ingest. The server checks the host key and stores the data
// in PostgreSQL. Metrics, events, trace and the enforcement log go every 1s;
// connections, bandwidth, stats and status every 3s.
type PushClient struct {
	httpSendFailures  atomic.Uint64
	httpDroppedEvents atomic.Uint64
	httpAccepted      atomic.Uint64
	serverURL         string // e.g. "http://localhost:9087"
	listenAddr        string // agent's own listen address (e.g. "0.0.0.0:9999")
	// HostKey is the bearer credential (wafh_*) issued by the UI per
	// registered host; it is sent as `X-Wafio-Host-Key`. Plumbed from
	// HostConfig.HostKey.
	HostKey string
	// requireHTTPS refuses what checkPushURL does (HostConfig.ServerRequireHTTPS).
	requireHTTPS bool
	// AgentName labels this process on the server side when multiple
	// agents of the same kind share a host (e.g. two WAF processes).
	AgentName         string
	containerEnricher *ContainerEnricher
	k8sWatcher        *K8sWatcher
	ebpfMgr           *wafebpf.Manager
	traceMgr          *wafebpf.TraceManager
	unitOf            func(*wafebpf.TraceEvent) (string, bool) // the unit an event is sent with
	httpClient        *http.Client
	lastEventPush     time.Time
	lastTracePush     time.Time
	lastEnforcePush   time.Time
}

// RuleStatsSnapshot contains current hit counts read directly from BPF maps.
// Sent every medium push (3s) so the control plane can show live hit counts.
type RuleStatsSnapshot struct {
	Blocklist       []wafebpf.BlocklistEntry       `json:"blocklist,omitempty"`
	Allowlist       []wafebpf.AllowlistEntry       `json:"allowlist,omitempty"`
	PortPolicies    []wafebpf.PortPolicyAPI        `json:"port_policies,omitempty"`
	EgressBlocklist []wafebpf.EgressBlocklistEntry `json:"egress_blocklist,omitempty"`
	TracePolicies   []tracePolicyHitEntry          `json:"trace_policies,omitempty"`
}

// sort orders every list by its key. BPF hash maps and the policy engine's
// map iterate in no fixed order; ruleStatsDelta compares lists by content.
func (s *RuleStatsSnapshot) sort() {
	slices.SortFunc(s.Blocklist, func(a, b wafebpf.BlocklistEntry) int { return strings.Compare(a.IP, b.IP) })
	slices.SortFunc(s.Allowlist, func(a, b wafebpf.AllowlistEntry) int { return strings.Compare(a.IP, b.IP) })
	slices.SortFunc(s.PortPolicies, func(a, b wafebpf.PortPolicyAPI) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), strings.Compare(a.Proto, b.Proto), strings.Compare(a.Direction, b.Direction))
	})
	slices.SortFunc(s.EgressBlocklist, func(a, b wafebpf.EgressBlocklistEntry) int { return strings.Compare(a.IP, b.IP) })
	slices.SortFunc(s.TracePolicies, func(a, b tracePolicyHitEntry) int { return cmp.Compare(a.PolicyID, b.PolicyID) })
}

// tracePolicyHitEntry carries only the fields needed to update hit counts on
// the control plane (policy ID + live counter). The full policy state is
// managed via the bundle/gRPC sync; hit counts need a lightweight side-channel.
type tracePolicyHitEntry struct {
	PolicyID uint32 `json:"policy_id"`
	HitCount uint64 `json:"hit_count"`
}

// PushPayload is the combined telemetry batch sent to the server.
type PushPayload struct {
	// traceByClass counts TraceEvents by push-queue class
	// (wafebpf.QueuedTraceClass), so a batch lost in transport is reported
	// to the trace manager's loss accounting. Not sent.
	traceByClass [3]int
	// traceUnencoded: drained trace events that failed to encode (already
	// counted as delivery loss), so fullBatch still sees a full drain.
	traceUnencoded int
	// traceFiltered: trace events the forwarding filter kept back at the
	// drain because ingest would discard them (not loss), so fullBatch still
	// sees a full drain. The events it holds back before they are queued
	// (admitTrace) never reach a batch and are not counted here.
	traceFiltered int
	// bytesCut: the byte bound stopped a drain.
	bytesCut bool
	// facts is PushClient.traceFacts (nil: nothing to add); marks are the marks of TraceEvents,
	// taken back when the batch is lost.
	facts func(e *wafebpf.TraceEvent, program *wafebpf.Program, queued uint64) (traceFacts, uint64)
	marks []uint64

	BatchID               string            `json:"batch_id,omitempty"`
	TelemetryDelivery     telemetryDelivery `json:"telemetry_delivery"`
	TelemetrySendFailures uint64            `json:"telemetry_send_failures"`
	// Host info snapshot (hostname, OS, kernel, CPU, memory, uptime, version).
	// Sent on every medium push so the control plane always knows the host.
	HostInfo *agentcore.HostInfo `json:"host_info,omitempty"`

	// Status (both eBPF and trace)
	EBPFStatus  json.RawMessage `json:"ebpf_status,omitempty"`
	TraceStatus json.RawMessage `json:"trace_status,omitempty"`

	Metrics     json.RawMessage   `json:"metrics,omitempty"`
	Events      []json.RawMessage `json:"events,omitempty"`
	Connections []json.RawMessage `json:"connections,omitempty"`
	Bandwidth   []json.RawMessage `json:"bandwidth,omitempty"`
	TraceEvents []json.RawMessage `json:"trace_events,omitempty"`
	TraceStats  json.RawMessage   `json:"trace_stats,omitempty"`
	Enforcement []json.RawMessage `json:"enforcement,omitempty"`

	// RuleStats reports current hit counts from BPF maps so the UI can
	// display live counters without querying the agent directly.
	RuleStats *RuleStatsSnapshot `json:"rule_stats,omitempty"`

	// TraceForward reports the stream's trace forwarding filter and the rule
	// hits of the events it kept back; only in the fast
	// batches of the gRPC stream.
	TraceForward *tracefilter.TraceForwardReport `json:"trace_forward,omitempty"`
}

// hasTraceForwardHits reports whether the batch carries rule hits of
// events the forwarding filter kept back: such a batch is sent even when it
// holds nothing else.
func (p *PushPayload) hasTraceForwardHits() bool {
	return p.TraceForward != nil && len(p.TraceForward.RuleHits) > 0
}

// checkPushURL accepts the URLs that keep the host key off the network in
// clear: https, and http to a loopback address.
func checkPushURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("server URL: %w", err)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if u.Hostname() == "localhost" {
			return nil
		}
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("server URL %q is not https or a loopback address: the host key is not encrypted on the way", u.Redacted())
}

func NewPushClient(serverURL, listenAddr string, ebpfMgr *wafebpf.Manager, traceMgr *wafebpf.TraceManager) *PushClient {
	pc := &PushClient{
		serverURL:       serverURL,
		listenAddr:      listenAddr,
		ebpfMgr:         ebpfMgr,
		traceMgr:        traceMgr,
		unitOf:          traceMgr.Unit,
		lastEventPush:   time.Now(),
		lastTracePush:   time.Now(),
		lastEnforcePush: time.Now(),
	}
	pc.httpClient = &http.Client{
		Timeout: 10 * time.Second,
		// A redirect carries the host key with it.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if req.URL.Scheme != "https" && via[len(via)-1].URL.Scheme == "https" {
				return errors.New("redirect from https to http refused")
			}
			if pc.requireHTTPS {
				return checkPushURL(req.URL.String())
			}
			return nil
		},
		Transport: &http.Transport{
			MaxIdleConns:        5,
			MaxIdleConnsPerHost: 5,
			IdleConnTimeout:     60 * time.Second,
		},
	}
	// Start container enricher (no-op if Docker is not available on this host)
	pc.containerEnricher = NewContainerEnricher()
	// K8s pod context watcher (no-op outside a Kubernetes cluster): pod name,
	// namespace and service account resolved live from the API watch.
	pc.k8sWatcher = NewK8sWatcher()
	return pc
}

// startEnrichment starts the container enricher (probes the Docker socket;
// no-op if unavailable) and, inside a Kubernetes cluster, the pod context
// watcher. Both transports call it: HTTP push once per Run, the gRPC stream
// once per connection (the gRPC path used to start only the container
// enricher, so pod name/namespace never reached trace events).
func (pc *PushClient) startEnrichment(ctx context.Context) {
	if pc.containerEnricher != nil {
		pc.containerEnricher.Start(ctx)
	}
	if pc.k8sWatcher.Available() {
		pc.k8sWatcher.Start(ctx)
		log.Printf("[push] k8s pod context watcher active")
	}
}

// Run starts the push loop. Blocks until ctx is cancelled.
func (pc *PushClient) Run(ctx context.Context) {
	pc.startEnrichment(ctx)

	// Fast tick: metrics + events + trace + enforcement (1s)
	fastTick := time.NewTicker(1 * time.Second)
	defer fastTick.Stop()

	// Medium tick: connections + bandwidth + stats + status (3s)
	mediumTick := time.NewTicker(3 * time.Second)
	defer mediumTick.Stop()

	pc.pushAll(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-fastTick.C:
			pc.pushFast(ctx)
		case <-mediumTick.C:
			pc.pushMedium(ctx)
		}
	}
}

func (pc *PushClient) pushAll(ctx context.Context) {
	payload := &PushPayload{}
	pc.collectFast(payload)
	pc.collectMedium(payload)
	pc.send(ctx, payload)
}

func (pc *PushClient) pushFast(ctx context.Context) {
	payload := &PushPayload{}
	pc.collectFast(payload)
	if payload.Metrics == nil && len(payload.Events) == 0 &&
		len(payload.TraceEvents) == 0 && len(payload.Enforcement) == 0 {
		return // nothing to send
	}
	pc.send(ctx, payload)
}

func (pc *PushClient) pushMedium(ctx context.Context) {
	payload := &PushPayload{}
	pc.collectMedium(payload)
	pc.send(ctx, payload)
}

func (pc *PushClient) collectFast(payload *PushPayload) { pc.collectFastBatch(payload, true, nil) }

// fastBatchLimit is how many firewall events, trace events and enforcement
// entries one collectFastBatch drains of each.
const fastBatchLimit = 500

// programWait is the longest time a batch waits for the first checks of the programs in it.
const programWait = 20 * time.Millisecond

// programDeadline is until when a batch waits for them: not at all with a batch or more queued.
func programDeadline(queued int, now time.Time) time.Time {
	if queued >= fastBatchLimit {
		return time.Time{}
	}
	return now.Add(programWait)
}

// A batch is bounded in bytes too, the control plane refusing one over 8 MiB:
// trace events and enforcement entries each stop at batchKindBytes, checked
// every drainChunk entries, and the strings a process chooses are cut at
// maxEventString. telemetryBatchReserve is what the retention keeps free for
// such a batch.
const (
	batchKindBytes        = 2 << 20
	drainChunk            = 16
	maxEventString        = 2048
	eventStringCut        = "...[cut]..."
	telemetryBatchReserve = 6 << 20
)

// capEventStrings shortens the long strings of e, keeping the start and the
// end of each: rules match on both.
func capEventStrings(e *wafebpf.TraceEvent) {
	for _, s := range []*string{&e.Cwd, &e.Filename, &e.Args, &e.Description} {
		*s = capString(*s)
	}
}

func capString(s string) string {
	if len(s) <= maxEventString {
		return s
	}
	tail := maxEventString / 4
	return strings.ToValidUTF8(s[:maxEventString-tail], "") + eventStringCut +
		strings.ToValidUTF8(s[len(s)-tail:], "")
}

// drainBatch takes up to fastBatchLimit queued entries, drainChunk at a time,
// and stops once they reach batchKindBytes; the rest stays queued, in order.
// add puts one entry into the batch and returns the bytes it took. cut: the
// byte bound stopped the drain.
func drainBatch[T any](drain func(limit int) []T, add func(*T) int) (cut bool) {
	size := 0
	for n := 0; n < fastBatchLimit; n += drainChunk {
		if size >= batchKindBytes {
			return true
		}
		entries := drain(min(drainChunk, fastBatchLimit-n))
		if len(entries) == 0 {
			break
		}
		for i := range entries {
			size += add(&entries[i])
		}
	}
	return false
}

// fullBatch reports whether a drained kind hit fastBatchLimit or the byte
// bound, i.e. more may be waiting.
func (p *PushPayload) fullBatch() bool {
	return p.bytesCut || len(p.Events) >= fastBatchLimit || p.traceByClass[0]+p.traceByClass[1]+p.traceByClass[2]+p.traceUnencoded+p.traceFiltered >= fastBatchLimit || len(p.Enforcement) >= fastBatchLimit
}

// traceFacts is what the agent says of an event beside the program of its process.
type traceFacts struct {
	Unit      string `json:"unit,omitempty"`
	UnitFresh bool   `json:"unit_fresh,omitempty"`
	AskedPath string `json:"asked_path,omitempty"` // of an exec_exit
	FirstSeen bool   `json:"first_seen,omitempty"`
}

// traceFacts is what to add to e, and the number of its mark (0: not marked). queued is the mark
// it got on its way into the queue.
func (pc *PushClient) traceFacts(e *wafebpf.TraceEvent, program *wafebpf.Program, queued uint64) (traceFacts, uint64) {
	answer, _ := program.Answer()
	facts := traceFacts{AskedPath: capString(program.AskedPath())}
	if pc.unitOf != nil {
		unit, fresh := pc.unitOf(e)
		if unit == "" && e.ContainerImage != "" {
			// As under Docker's cgroupfs driver. The control plane judges no event without a unit, and
			// names the service of this one by the image.
			unit = "container"
		}
		if unit != "" {
			facts.Unit, facts.UnitFresh = unit, fresh
		}
	}
	mark := traceMarks.claimQueued(queued, e, answer.Path, facts.AskedPath, facts.Unit, time.Now())
	facts.FirstSeen = mark != 0
	return facts, mark
}

// markTrace is the mark of an event on its way into a long queue (TraceMarks). One whose program is
// still being checked, or whose container is not known yet, is marked by what is known until the
// drain: by the path a start asked for, and as an event of no container.
func (pc *PushClient) markTrace(evt wafebpf.TraceEvent, program *wafebpf.Program) uint64 {
	if !listed(&evt) {
		return 0
	}
	pc.enrichTraceCached(&evt)
	capEventStrings(&evt)
	_, mark := pc.traceFacts(&evt, program, 0)
	return mark
}

// marshalTraceEvent is a trace event as it is sent: with what is known of the
// program of its process.
func marshalTraceEvent(e *wafebpf.TraceEvent, program wafebpf.ProgramAnswer, facts traceFacts) ([]byte, error) {
	return json.Marshal(struct {
		*wafebpf.TraceEvent
		wafebpf.ProgramAnswer
		traceFacts
	}{e, program, facts})
}

// addTraceEvent encodes one drained trace event into the batch unless the
// forwarding filter fwd keeps it back (counted in traceFiltered, not loss).
// The filter decides on the bytes ingest would decode, so after the
// container enrichment detection rules may read. false: the event could
// not be encoded (counted in traceUnencoded; the caller notes the loss).
// queued is the mark of the event so far.
func (p *PushPayload) addTraceEvent(e *wafebpf.TraceEvent, program *wafebpf.Program, queued uint64, fwd *traceForwardFilter) bool {
	capEventStrings(e)
	answer, _ := program.Answer() // a check still running: sent without the path
	var facts traceFacts
	var mark uint64
	if p.facts != nil {
		facts, mark = p.facts(e, program, queued)
	}
	b, err := marshalTraceEvent(e, answer, facts)
	if err != nil {
		traceMarks.release(mark)
		p.traceUnencoded++
		return false
	}
	if fwd.drop(b) {
		traceMarks.release(mark)
		p.traceFiltered++
		return true
	}
	p.TraceEvents = append(p.TraceEvents, b)
	p.addMark(mark)
	p.traceByClass[wafebpf.QueuedTraceClass(e)]++
	return true
}

// addQueuedTrace adds one drained trace event to the batch. An event that
// carries its JSON was decided before it was queued (admitTrace) and goes as
// it is; any other takes the drain-time path, addTraceEvent. false: as
// addTraceEvent.
func (p *PushPayload) addQueuedTrace(q *wafebpf.QueuedTraceEvent, fwd *traceForwardFilter) bool {
	if q.Encoded == nil {
		return p.addTraceEvent(&q.Event, q.Program, q.Mark, fwd)
	}
	p.TraceEvents = append(p.TraceEvents, q.Encoded)
	p.traceByClass[q.Class]++
	p.addMark(q.Mark)
	return true
}

func (p *PushPayload) addMark(mark uint64) {
	if mark != 0 {
		p.marks = append(p.marks, mark)
	}
}

// collectFastBatch fills a fast batch. fwd is the gRPC stream's trace
// forwarding filter; nil (HTTP push) sends every event and
// no report.
func (pc *PushClient) collectFastBatch(payload *PushPayload, metrics bool, fwd *traceForwardFilter) {
	if metrics && pc.ebpfMgr != nil {
		if m, err := pc.ebpfMgr.ReadMetrics(); err == nil {
			if b, err := json.Marshal(m); err == nil {
				payload.Metrics = b
			}
		}
	}

	// Events (firewall perf events: drain since last push)
	if pc.ebpfMgr != nil {
		evts := pc.ebpfMgr.DrainRecentEvents(fastBatchLimit)
		if len(evts) > 0 {
			for _, e := range evts {
				if b, err := json.Marshal(e); err == nil {
					payload.Events = append(payload.Events, b)
				}
			}
		}
	}

	if pc.traceMgr != nil {
		payload.facts = pc.traceFacts
		// Without its path an event is of another entry. A check takes well below a millisecond
		// unless a disk is slow.
		settled := programDeadline(pc.traceMgr.QueuedEvents(), time.Now())
		cut := drainBatch(pc.traceMgr.DrainTraceBatch, func(q *wafebpf.QueuedTraceEvent) int {
			if q.Encoded == nil && pc.containerEnricher != nil {
				pc.enrichTraceEvent(&q.Event)
			}
			if listed(&q.Event) {
				q.Program.Await(settled)
			}
			had := len(payload.TraceEvents)
			if !payload.addQueuedTrace(q, fwd) {
				// Drained but never sent: count it as delivery loss.
				var lost [3]int
				lost[q.Class]++
				pc.traceMgr.NoteDeliveryLoss(lost)
			}
			if len(payload.TraceEvents) == had {
				return 0 // kept back by the filter, or not encodable
			}
			return len(payload.TraceEvents[had])
		})
		payload.bytesCut = payload.bytesCut || cut
		payload.TraceForward = fwd.report()
	}

	// Enforcement log: Drain (not Get) so the same entries are not
	// re-pushed every tick. Server has ON CONFLICT DO NOTHING as a
	// safety-net (migration 000026) for any retry path that may be
	// added later.
	if pc.traceMgr != nil {
		cut := drainBatch(pc.traceMgr.DrainEnforcementLog, func(e *wafebpf.EnforcementLogEntry) int {
			capEventStrings(&e.Event)
			b, err := json.Marshal(e)
			if err != nil {
				return 0
			}
			payload.Enforcement = append(payload.Enforcement, b)
			return len(b)
		})
		payload.bytesCut = payload.bytesCut || cut
	}
}

func (pc *PushClient) collectMedium(payload *PushPayload) { pc.collectMediumWith(payload, true, nil) }

// collectMediumWith fills the medium payload. snapshots: include the
// connections and bandwidth snapshots (the gRPC stream sends
// them on demand); rules, when set, keeps the rule hit counts to the lists
// that changed.
func (pc *PushClient) collectMediumWith(payload *PushPayload, snapshots bool, rules *ruleStatsDelta) {
	// Host info: attached on every medium push so the server can keep the
	// agents table in sync with what the host currently looks like.
	info := collectHostInfo("ebpf")
	payload.HostInfo = &info

	pc.collectStatus(payload)
	if snapshots {
		pc.collectSnapshots(payload)
	}
	if pc.ebpfMgr != nil || pc.traceMgr != nil {
		// BPF map hit counts for display in the UI
		snap := pc.collectRuleStats()
		payload.RuleStats = snap
		if rules != nil {
			payload.RuleStats = rules.filter(snap, time.Now())
		}
	}
}

// collectStatus adds the firewall status, the trace status and the trace stats.
func (pc *PushClient) collectStatus(payload *PushPayload) {
	if pc.ebpfMgr != nil {
		st := pc.ebpfMgr.Status()
		if b, err := json.Marshal(st); err == nil {
			payload.EBPFStatus = b
		}
	}
	if pc.traceMgr != nil {
		st := pc.traceMgr.Status()
		fillTraceForwardStatus(&st)
		if b, err := json.Marshal(st); err == nil {
			payload.TraceStatus = b
		}
	}
	if pc.traceMgr != nil {
		if s, err := pc.traceMgr.GetStats(); err == nil {
			if b, err := json.Marshal(s); err == nil {
				payload.TraceStats = b
			}
		}
	}
}

// collectSnapshots adds up to 500 connections and 500 bandwidth entries.
func (pc *PushClient) collectSnapshots(payload *PushPayload) {
	if pc.ebpfMgr == nil {
		return
	}
	if conns, err := pc.ebpfMgr.ListConnections(500); err == nil {
		for _, c := range conns {
			if b, err := json.Marshal(c); err == nil {
				payload.Connections = append(payload.Connections, b)
			}
		}
	}
	if bw, err := pc.ebpfMgr.ListBandwidth(500); err == nil {
		for _, e := range bw {
			if b, err := json.Marshal(e); err == nil {
				payload.Bandwidth = append(payload.Bandwidth, b)
			}
		}
	}
}

// collectRuleStats reads the hit counts of the firewall lists and the trace
// policies, each list ordered by its key.
func (pc *PushClient) collectRuleStats() *RuleStatsSnapshot {
	snap := &RuleStatsSnapshot{}
	if pc.ebpfMgr != nil {
		if bl, err := pc.ebpfMgr.ListBlocklist(0); err == nil {
			snap.Blocklist = bl
		}
		if al, err := pc.ebpfMgr.ListAllowlist(0); err == nil {
			snap.Allowlist = al
		}
		if pp, err := pc.ebpfMgr.ListPortPolicies(0); err == nil {
			snap.PortPolicies = pp
		}
		if eg, err := pc.ebpfMgr.ListEgressBlocklist(0); err == nil {
			snap.EgressBlocklist = eg
		}
	}
	if pc.traceMgr != nil {
		for _, p := range pc.traceMgr.ListPolicies() {
			snap.TracePolicies = append(snap.TracePolicies, tracePolicyHitEntry{
				PolicyID: p.ID,
				HitCount: p.HitCount,
			})
		}
	}
	snap.sort()
	return snap
}

func (pc *PushClient) send(ctx context.Context, payload *PushPayload) {
	payload.TelemetrySendFailures = pc.httpSendFailures.Load()
	payload.TelemetryDelivery = telemetryDelivery{ProcessAccepted: pc.httpAccepted.Load(), DroppedBatches: pc.httpSendFailures.Load(), DroppedEvents: pc.httpDroppedEvents.Load()}
	recordFailure := func() {
		pc.httpSendFailures.Add(1)
		pc.httpDroppedEvents.Add(uint64(len(payload.Events) + len(payload.TraceEvents) + len(payload.Enforcement)))
		if pc.traceMgr != nil {
			pc.traceMgr.NoteDeliveryLoss(payload.traceByClass)
		}
		traceMarks.release(payload.marks...)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		recordFailure()
		return
	}

	url := fmt.Sprintf("%s/api/internal/host/ingest", pc.serverURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		recordFailure()
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if pc.HostKey != "" {
		req.Header.Set("X-Wafio-Host-Key", pc.HostKey)
	}
	if pc.AgentName != "" {
		req.Header.Set("X-Wafio-Agent-Name", pc.AgentName)
	}
	if pc.listenAddr != "" {
		req.Header.Set("X-Agent-Listen", pc.listenAddr)
	}

	resp, err := pc.httpClient.Do(req)
	if err != nil {
		recordFailure()
		// Log periodically, not every second
		log.Printf("[push] server unreachable: %v", err)
		return
	}
	defer func() { _ = resp.Body.Close() }() // read side of the body; a close error changes nothing
	_, _ = io.Copy(io.Discard, resp.Body)    // best-effort drain for connection reuse

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		recordFailure()
		log.Printf("[push] server returned %d", resp.StatusCode)
		return
	}
	pc.httpAccepted.Add(1)
	reapplyUnrelaxed() // the server is reached: close DNS again if the restore opened it
}

// hookTraces has trace events marked and decided before they are queued while the queue is long.
// The stream undoes the second at its end, so the events of a gap wait undecided.
func (pc *PushClient) hookTraces(tMgr *wafebpf.TraceManager, fwd *traceForwardFilter) {
	tMgr.SetTraceAdmit(pc.admitTrace(fwd))
	tMgr.SetTraceMarks(wafebpf.TraceMarks{Mark: pc.markTrace, Unmark: func(mark uint64) { traceMarks.release(mark) }})
}

// admitTrace is the stream's TraceAdmit hook: with a filter in force it
// enriches, encodes and decides a trace event before the event is queued, so
// outside a pause an event the filter keeps back takes no queue slot and no
// place in the 500 events of a batch. The trace manager asks it while the
// queue is long and no pause runs.
// The hits and counts go through fwd.drop as they do at the drain. It leaves
// the event to the drain when there is no filter, when the event does not
// encode, and when the enricher cannot yet say whether a container owns the
// event's cgroup: a container's first events are recorded before the runtime
// reports the container, and the filter must see them with their container
// fields. An event whose program is still being checked waits for the drain too.
func (pc *PushClient) admitTrace(fwd *traceForwardFilter) wafebpf.TraceAdmit {
	return func(evt wafebpf.TraceEvent, program *wafebpf.Program) ([]byte, bool) {
		answer, pending := program.Answer()
		if pending || !fwd.filtering() || !pc.enrichTraceCached(&evt) {
			return nil, false
		}
		capEventStrings(&evt)
		facts, mark := pc.traceFacts(&evt, program, 0)
		b, err := marshalTraceEvent(&evt, answer, facts)
		hold := err == nil && fwd.drop(b)
		if err != nil || hold {
			traceMarks.release(mark)
			return nil, hold
		}
		return b, false
	}
}

// enrichTraceEvent adds container metadata to a trace event using the
// ContainerEnricher's cgroup_id → container lookup. If the event doesn't
// match a running container, the event is left unchanged.
func (pc *PushClient) enrichTraceEvent(e *wafebpf.TraceEvent) {
	if pc.containerEnricher == nil || e.CgroupID == 0 {
		return
	}
	pc.addContainerInfo(e, pc.containerEnricher.EnrichProcess(e.CgroupID, e.PID))
}

// enrichTraceCached is enrichTraceEvent from the enricher's maps alone, with
// no cgroup walk. false: the enricher cannot yet say whether a container owns
// the event's cgroup, and the event is left unchanged.
func (pc *PushClient) enrichTraceCached(e *wafebpf.TraceEvent) bool {
	if pc.containerEnricher == nil || e.CgroupID == 0 {
		return true
	}
	info, known := pc.containerEnricher.EnrichCached(e.CgroupID)
	if known {
		pc.addContainerInfo(e, info)
	}
	return known
}

// addContainerInfo copies a container's metadata, and the pod context the k8s
// watcher holds for it, into e; nil info leaves e unchanged.
func (pc *PushClient) addContainerInfo(e *wafebpf.TraceEvent, info *ContainerInfo) {
	if info == nil {
		return
	}
	e.ContainerID = info.ContainerID
	if len(e.ContainerID) > 12 {
		e.ContainerID = e.ContainerID[:12]
	}
	e.ContainerImage = info.ContainerImage
	e.ContainerName = info.ContainerName
	e.IsContainer = true
	e.IsPrivileged = info.IsPrivileged
	e.K8sPod = info.K8sPod
	e.K8sNamespace = info.K8sNamespace
	// K8s watcher supersedes docker-label-derived pod context with live
	// API data and adds the service account.
	if pctx, ok := pc.k8sWatcher.Lookup(info.ContainerID); ok {
		e.K8sPod = pctx.PodName
		e.K8sNamespace = pctx.Namespace
		if e.K8sServiceAccount == "" {
			e.K8sServiceAccount = pctx.ServiceAccount
		}
	}
}
