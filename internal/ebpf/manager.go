//go:build linux

package ebpf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/vishvananda/netlink"
)

// Map names. They must match the SEC(".maps") names in the BPF C.
const (
	mapConfig           = "wafio_config"
	mapAllow4           = "wafio_allow4" // ingress lists, LPM tries
	mapAllow6           = "wafio_allow6"
	mapAllowScopes      = "wafio_allow_scopes" // marker: the walk matches port scopes
	mapBlock4           = "wafio_block4"
	mapBlock6           = "wafio_block6"
	mapRateConfig       = "wafio_rate_config"
	mapGeoBlocked       = "wafio_geo_blocked"
	mapGeoCIDR4         = "wafio_geo_cidr4"
	mapGeoCIDR6         = "wafio_geo_cidr6"
	mapGeoConfig        = "wafio_geo_config"
	mapGeoLocal4        = "wafio_geo_local4"
	mapGeoLocal6        = "wafio_geo_local6"
	mapMetrics          = "wafio_metrics"
	mapEvents           = "wafio_events"
	mapPortscanCfg      = "wafio_portscan_config"
	mapAnomalyConfig    = "wafio_anomaly_config"
	mapPortPolicy       = "wafio_port_policy"
	mapPortPolicyConfig = "wafio_port_policy_config"
	mapOtherProto       = "wafio_other_proto" // marker: the object applies OTHER_PROTO_*
	mapEgressBlocklist  = "wafio_egress_blocklist"
	mapEgressSubnetV4   = "wafio_egress_subnet_v4"
	mapEgressSubnetV6   = "wafio_egress_subnet_v6"
	mapCPEndpoints      = "wafio_cp_endpoints"
	mapAgentUIDs        = "wafio_agent_uids"
	mapDHCPPending      = "wafio_dhcp_pending"
	mapDHCPServers      = "wafio_dhcp_servers"
)

// Manager loads, attaches, and manages all Wafio eBPF programs and maps.
type Manager struct {
	perfLostSamples atomic.Uint64
	decodeFailures  atomic.Uint64
	mu              sync.RWMutex

	// xdpUnfiltered: the families the loaded XDP object passes unfiltered.
	xdpUnfiltered []string
	// prune: where the metrics poller stands in each detection map.
	prune [3]pruneState

	xdpColl *ebpf.Collection
	tcColl  *ebpf.Collection

	xdpLink       link.Link
	tcIngressLink link.Link
	tcEgressLink  link.Link
	legacyTC      *legacyTCAttachment

	// shortcut map references (from xdpColl / tcColl)
	configMap          *ebpf.Map
	allow4Map          *ebpf.Map // nil on objects without the prefix IP lists
	allow6Map          *ebpf.Map
	allowScopesMap     *ebpf.Map // marker: nil on objects that do not match allowlist ports
	block4Map          *ebpf.Map
	block6Map          *ebpf.Map
	jailMap            *ebpf.Map // WAF-agent jail, apart from the operator lists
	rateConfigMap      *ebpf.Map
	rateStateMap       *ebpf.Map
	synStateMap        *ebpf.Map
	conntrackMap       *ebpf.Map
	conntrackInMap     *ebpf.Map // nil while conntrackMap holds its entries too
	takenOver          *ebpf.Map // conntrackMap once TakeOverForwarded ran on it
	geoipMap           *ebpf.Map
	geoBlockedMap      *ebpf.Map
	geoCIDR4Map        *ebpf.Map
	geoCIDR6Map        *ebpf.Map
	geoConfigMap       *ebpf.Map // nil on objects older than geo allow mode
	geoLocal4Map       *ebpf.Map // the XDP interface's subnets (allow mode, UDP)
	geoLocal6Map       *ebpf.Map
	metricsMap         *ebpf.Map
	eventsMap          *ebpf.Map
	portscanMap        *ebpf.Map
	portscanCfgMap     *ebpf.Map
	bandwidthMap       *ebpf.Map
	anomalyConfigMap   *ebpf.Map
	portPolicyMap      *ebpf.Map
	portPolicyCfgMap   *ebpf.Map
	egressBlocklistMap *ebpf.Map
	egressSubnetV4Map  *ebpf.Map
	egressSubnetV6Map  *ebpf.Map
	cpEndpointsMap     *ebpf.Map // nil on objects without the exemptions
	agentUIDsMap       *ebpf.Map // nil on objects that let every process reach the control plane
	stateFullMap       *ebpf.Map // refused inserts of the per-source state maps; nil on older objects

	// lockoutExemptions: both objects carry the reply and control-plane
	// exemptions (the shared wafio_cp_endpoints map is their ABI marker).
	lockoutExemptions bool
	// cpPort: control-plane port from the last SetControlPlaneEndpoints.
	cpPort uint16
	// cpExpected: the agent has a control plane configured.
	cpExpected bool
	// geoState: what the last ApplyGeoRanges left in the geo maps.
	geoState GeoRangeState
	// geoDegraded*: why the desired geo policy is not enforced and what the
	// dataplane holds instead (SetGeoDegraded).
	geoDegradedCode    string
	geoDegradedState   string
	geoDegradedMessage string
	// allowlistScopedSkipped: port-scoped allowlist entries of the last
	// applied desired state this object could not enforce (not written).
	allowlistScopedSkipped int

	perfReader *perf.Reader

	cfg ManagerConfig
	log *log.Logger

	running   bool
	startedAt time.Time
	ifIndex   int
	ifName    string
	// xdpMode: the mode XDP is attached in; auto unless generic mode had to
	// stand in for native mode.
	xdpMode XDPAttachMode
	// xdpLost: XDP was detached from the running firewall and is not back.
	xdpLost bool
	// downReason, nextRetry: why the firewall or a part of it is not in place
	// and when it is tried again (SetDown).
	downReason string
	nextRetry  time.Time

	events chan Event

	// recentEvents is the non-destructive ring of the newest events: the
	// snapshot API and every stream client read it, each with its own cursor.
	recentEvents   *eventRing[Event]
	recentEventsMu sync.Mutex

	// pushQueue is the destructive FIFO only the telemetry push loop drains.
	pushQueue *drainQueue[Event]

	// metrics snapshot (updated by poller)
	lastMetrics   *Metrics
	lastMetricsMu sync.RWMutex
	prevMetrics   *MetricsVal
	prevMetricsAt time.Time

	// map capacity (sampled by the poller, read by Status)
	capMu     sync.Mutex
	capSample []MapCapacity
	capAt     time.Time
	fullTrack mapFullTracker
	counter   entryCounter
	// jailFull counts the jail entries refused because the jail was full;
	// jailSweptAt is when a full jail was last swept (kernel time, claimJailSweep).
	jailFull    atomic.Uint64
	jailSweptAt atomic.Int64
	jailMu      sync.Mutex // one jail write at a time, and jailNoneToEvict
	// jailNoneToEvict: the last sweep of a full jail freed nothing. Until one
	// does, a full jail is swept once in jailSweepEvery at most.
	jailNoneToEvict bool

	// agentUIDs are the users last seen in the WAF agent's service, and
	// agentUIDsLost says that they could not be read since. Start and the poller
	// use both, never at once.
	agentUIDs     []uint32
	agentUIDsLost bool

	// background goroutines
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// The map entries hold kernel time (bpf_ktime_get_ns, CLOCK_MONOTONIC), which a
// change of the wall clock does not move. It stands still while the host is
// suspended, so an entry ends that much later.

var shownOffset atomic.Int64 // the last bootOffset

// bootOffset is what the wall clock is ahead of the kernel's clock now. It
// stays the same while the two differ from it by less than offsetSlack: a new
// reading for each event would put events that are close out of order.
func bootOffset() time.Duration {
	last := shownOffset.Load()
	off := nextOffset(last, func() int64 {
		now, _ := monotonicNow()
		return time.Now().UnixNano() - i64FromU64(now)
	})
	if off != last {
		shownOffset.Store(off)
	}
	return time.Duration(off)
}

const offsetSlack = 10 * time.Millisecond

// nextOffset is last, or what read gives when that differs from it. A pause
// between the two clocks of one reading makes it too large, never too small:
// of three readings the smallest counts.
func nextOffset(last int64, read func() int64) int64 {
	off := int64(math.MaxInt64)
	for range 3 {
		off = min(off, read())
		if d := time.Duration(off - last); d > -offsetSlack && d < offsetSlack {
			return last
		}
	}
	return off
}

// bpfTimeToWall converts a bpf_ktime_get_ns() value to wall-clock time.
func (m *Manager) bpfTimeToWall(ns uint64) time.Time {
	return time.Unix(0, i64FromU64(ns)+int64(bootOffset()))
}

// wallToKtime is the bpf_ktime_get_ns() value that is as far from now as the
// wall-clock time wallNs (Unix ns) is.
func (m *Manager) wallToKtime(wallNs int64) uint64 {
	return u64FromInt64(max(i64FromU64(m.ktimeNow())+wallNs-time.Now().UnixNano(), 0))
}

// ktimeNow returns the current time as bpf_ktime_get_ns() monotonic nanoseconds.
func (m *Manager) ktimeNow() uint64 {
	now, _ := monotonicNow()
	return now
}

// NewManager creates (but does not start) an eBPF manager.
func NewManager(cfg ManagerConfig, logger *log.Logger) *Manager {
	if cfg.PinPath == "" {
		cfg.PinPath = "/sys/fs/bpf/wafio"
	}
	if cfg.EventBufferSize <= 0 {
		cfg.EventBufferSize = 128 // pages → 128×4KB = 512KB ring
	}
	if cfg.EventChanSize <= 0 {
		cfg.EventChanSize = 4096
	}
	if cfg.MetricsPollMs <= 0 {
		cfg.MetricsPollMs = 1000
	}
	if logger == nil {
		logger = log.New(os.Stderr, "[ebpf] ", log.LstdFlags|log.Lmsgprefix)
	}
	return &Manager{
		cfg:          cfg,
		log:          logger,
		events:       make(chan Event, cfg.EventChanSize),
		recentEvents: newEventRing[Event](1000),
		pushQueue:    newDrainQueue[Event](4096),
	}
}

// Start loads both XDP and TC programs, attaches them to the interface,
// and starts background perf-event and metrics pollers.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.running {
		return fmt.Errorf("ebpf manager already running on %s", m.ifName)
	}

	iface, err := linkByName(m.cfg.Interface)
	if err != nil {
		return err
	}
	m.ifIndex = iface.Index
	m.ifName = iface.Name

	if err := m.makePinDir(); err != nil {
		return err
	}

	if err := m.loadXDP(); err != nil {
		m.cleanup()
		return fmt.Errorf("load XDP: %w", objectError{err})
	}

	// TC reuses the maps XDP created.
	if err := m.loadTC(); err != nil {
		m.cleanup()
		return fmt.Errorf("load TC: %w", objectError{err})
	}

	// Before the attach: a pinned policy may be for the agents only.
	m.refreshAgentUIDs("/proc")

	if err := m.attachXDP(); err != nil {
		m.cleanup()
		return fmt.Errorf("attach XDP: %w", err)
	}

	if err := m.attachTC(); err != nil {
		m.cleanup()
		return fmt.Errorf("attach TC: %w", err)
	}

	if err := m.writeDefaultConfig(); err != nil {
		m.log.Printf("WARN: write default config: %v", err)
	}

	if err := m.startPerfReader(); err != nil {
		m.log.Printf("WARN: start perf reader: %v", err)
	}

	bgCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.running = true
	m.startedAt = time.Now()
	m.downReason, m.nextRetry = "", time.Time{}

	m.wg.Add(2)
	go m.perfReaderLoop(bgCtx)
	go m.metricsPollerLoop(bgCtx)

	m.log.Printf("eBPF started: iface=%s (idx %d) xdp=%s pin=%s",
		m.ifName, m.ifIndex, m.cfg.XDPMode, m.cfg.PinPath)
	return nil
}

// Stop detaches programs, closes all objects, and drains background goroutines.
func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.running {
		return nil
	}

	m.log.Printf("stopping eBPF on %s …", m.ifName)
	m.running = false

	if m.cancel != nil {
		m.cancel()
	}

	// Close perf reader (unblocks perfReaderLoop).
	if m.perfReader != nil {
		_ = m.perfReader.Close() // unblocks the reader loop; nothing to report on shutdown
	}

	m.mu.Unlock()
	m.wg.Wait() // wait for goroutines outside lock
	m.mu.Lock()

	m.cleanup()
	m.log.Printf("eBPF stopped")
	return nil
}

// SetDown records why the firewall, or a part of it, is not in place and when it
// is tried again; Status reports both. An empty reason clears them.
func (m *Manager) SetDown(reason string, nextTry time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.downReason, m.nextRetry = reason, nextTry
}

// IsRunning reports whether the manager is running.
func (m *Manager) IsRunning() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.running
}

// Events returns a read-only channel of decoded perf events.
func (m *Manager) Events() <-chan Event {
	return m.events
}

func (m *Manager) loadXDP() error {
	spec, err := m.loadSpec(m.cfg.XDPObjectPath)
	if err != nil {
		return err
	}

	// The tail-call PROG_ARRAY must never be pinned: a reused pin would
	// hold program FDs from the previous load (stale after reload).
	if pa := spec.Maps["wafio_xdp_progs"]; pa != nil {
		pa.Pinning = ebpf.PinNone
	}
	applyMapSizes(spec.Maps, m.cfg.MapSizes)
	// Both objects use the table or none does. loadTC reports a TC object that
	// cannot be read.
	tc, _ := m.loadSpec(m.cfg.TCObjectPath)
	conntrackIn := hasConntrackIn(spec) && hasConntrackIn(tc)
	if conntrackIn {
		if err := useConntrackIn(spec); err != nil {
			return err
		}
	}

	opts := ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{
			PinPath: m.cfg.PinPath,
		},
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil {
		return fmt.Errorf("new XDP collection: %w", err)
	}
	m.xdpColl = coll

	m.configMap = coll.Maps[mapConfig]
	m.allow4Map = coll.Maps[mapAllow4]
	m.allow6Map = coll.Maps[mapAllow6]
	m.allowScopesMap = coll.Maps[mapAllowScopes]
	m.block4Map = coll.Maps[mapBlock4]
	m.block6Map = coll.Maps[mapBlock6]
	m.jailMap = coll.Maps[mapJail]
	m.rateConfigMap = coll.Maps[mapRateConfig]
	m.rateStateMap = coll.Maps[mapRateState]
	m.synStateMap = coll.Maps[mapSynState]
	m.conntrackMap = coll.Maps[mapConntrack]
	if conntrackIn {
		m.conntrackInMap = coll.Maps[mapConntrackIn]
	}
	m.geoipMap = coll.Maps[mapGeoIP]
	m.geoBlockedMap = coll.Maps[mapGeoBlocked]
	m.geoCIDR4Map = coll.Maps[mapGeoCIDR4]
	m.geoCIDR6Map = coll.Maps[mapGeoCIDR6]
	m.geoConfigMap = coll.Maps[mapGeoConfig]
	m.geoLocal4Map = coll.Maps[mapGeoLocal4]
	m.geoLocal6Map = coll.Maps[mapGeoLocal6]
	m.geoState = GeoRangeState{Mode: GeoModeBlock}
	m.geoDegradedCode, m.geoDegradedState, m.geoDegradedMessage = "", "", ""
	m.metricsMap = coll.Maps[mapMetrics]
	m.eventsMap = coll.Maps[mapEvents]
	m.portscanMap = coll.Maps[mapPortscan]
	m.portscanCfgMap = coll.Maps[mapPortscanCfg]
	m.portPolicyMap = coll.Maps[mapPortPolicy]
	m.portPolicyCfgMap = coll.Maps[mapPortPolicyConfig]
	m.egressBlocklistMap = coll.Maps[mapEgressBlocklist]
	m.cpEndpointsMap = coll.Maps[mapCPEndpoints]
	m.stateFullMap = coll.Maps[mapStateFull]

	// Populate the tail-call PROG_ARRAY: entry dispatches to per-family
	// sub-programs. Each gets its own verifier budget (kernel 5.15).
	m.armXDPFamilies(coll)

	return nil
}

// armXDPFamilies arms the dispatch array of coll and notes what it could not.
func (m *Manager) armXDPFamilies(coll *ebpf.Collection) {
	m.xdpUnfiltered = nil
	progArray := coll.Maps["wafio_xdp_progs"]
	if progArray == nil {
		return
	}
	m.xdpUnfiltered = armXDPDispatch(func(slot uint32, name string) error {
		prog := coll.Programs[name]
		if prog == nil {
			return errors.New("the object has no such program")
		}
		return progArray.Update(slot, u32FromInt(prog.FD()), ebpf.UpdateAny)
	})
	for _, w := range m.xdpUnfiltered {
		m.log.Printf("ERROR: %s", w)
	}
	if len(m.xdpUnfiltered) == 0 {
		m.log.Printf("XDP tail-call dispatch armed (v4=idx0, v6=idx1)")
	}
}

// RearmXDP tries again to arm an address family that could not be armed; the
// agent calls it with every policy it applies.
func (m *Manager) RearmXDP() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.xdpUnfiltered) > 0 && m.xdpColl != nil {
		m.armXDPFamilies(m.xdpColl)
	}
}

// armXDPDispatch fills both slots of the dispatch array with set. The entry
// program passes a family whose slot is empty, so each one that cannot be set
// is returned as a coverage warning. The attach goes ahead: the other family
// and TC still filter, and no attach mode would fill the slot.
func armXDPDispatch(set func(slot uint32, program string) error) (unfiltered []string) {
	for slot, f := range []struct{ family, program string }{{"IPv4", "wafio_xdp_v4"}, {"IPv6", "wafio_xdp_v6"}} {
		if err := set(u32FromInt(slot), f.program); err != nil {
			unfiltered = append(unfiltered, fmt.Sprintf("XDP does not filter %s: %s is not armed (%v)", f.family, f.program, err))
		}
	}
	return unfiltered
}

func (m *Manager) loadTC() error {
	spec, err := m.loadSpec(m.cfg.TCObjectPath)
	if err != nil {
		return err
	}

	// Reuse shared maps from XDP collection. A replacement must exist in the
	// TC spec (cilium/ebpf rejects unknown names), so a TC object older than
	// the XDP object still loads, without the maps it does not know.
	//
	// Size and flags of each replacement are those of the XDP map: the
	// objects may declare other sizes or flags (an older TC object, another
	// scale), and cilium/ebpf refuses a replacement that differs, which would
	// leave the firewall without TC.
	applyMapSizes(spec.Maps, m.cfg.MapSizes)
	replacements := make(map[string]*ebpf.Map)
	if m.conntrackInMap != nil {
		if err := useConntrackIn(spec); err != nil {
			return err
		}
	}
	shared := []string{mapConfig, mapConntrack, mapConntrackIn, mapEvents, mapMetrics,
		mapPortPolicy, mapPortPolicyConfig, mapEgressBlocklist, mapCPEndpoints,
		mapDHCPPending, mapDHCPServers}
	for _, name := range shared {
		if xm := m.xdpColl.Maps[name]; xm != nil && spec.Maps[name] != nil {
			spec.Maps[name].MaxEntries = xm.MaxEntries()
			spec.Maps[name].Flags = xm.Flags()
			replacements[name] = xm
		}
	}

	opts := ebpf.CollectionOptions{
		MapReplacements: replacements,
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil {
		return fmt.Errorf("new TC collection: %w", err)
	}
	m.tcColl = coll

	m.bandwidthMap = coll.Maps[mapBandwidth]
	m.anomalyConfigMap = coll.Maps[mapAnomalyConfig]
	m.egressSubnetV4Map = coll.Maps[mapEgressSubnetV4]
	m.egressSubnetV6Map = coll.Maps[mapEgressSubnetV6]
	m.agentUIDsMap = coll.Maps[mapAgentUIDs]
	m.lockoutExemptions = m.cpEndpointsMap != nil && replacements[mapCPEndpoints] != nil

	return nil
}

// conntrackInShared is the constant of an object that turns wafio_conntrack_in on.
const conntrackInShared = "conntrack_in_shared"

func hasConntrackIn(spec *ebpf.CollectionSpec) bool {
	return spec != nil && spec.Maps[mapConntrackIn] != nil && spec.Variables[conntrackInShared] != nil
}

// useConntrackIn makes an object keep the inbound entries that need no handshake
// in a table of their own. An object that is loaded without it keeps them in
// wafio_conntrack.
func useConntrackIn(spec *ebpf.CollectionSpec) error {
	if err := spec.Variables[conntrackInShared].Set(uint32(1)); err != nil {
		return fmt.Errorf("set %s: %w", conntrackInShared, err)
	}
	return nil
}

func (m *Manager) loadSpec(path string) (*ebpf.CollectionSpec, error) {
	if path == "" {
		return nil, fmt.Errorf("BPF object path not configured")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return spec, nil
}

func (m *Manager) attachXDP() error {
	prog := m.xdpColl.Programs["wafio_xdp_firewall"]
	if prog == nil {
		return fmt.Errorf("XDP program 'wafio_xdp_firewall' not found in collection")
	}

	opts := link.XDPOptions{
		Program:   prog,
		Interface: m.ifIndex,
	}
	switch m.cfg.XDPMode {
	case XDPModeSKB:
		opts.Flags = link.XDPGenericMode
	case XDPModeDriver:
		opts.Flags = link.XDPDriverMode
	case XDPModeHW:
		opts.Flags = link.XDPOffloadMode
	}

	m.xdpMode = m.cfg.XDPMode
	l, err := link.AttachXDP(opts)
	// A driver with native XDP can refuse the program (MTU, queues, LRO) and
	// the kernel does not fall back. A mode set by hand stays as it is.
	if err != nil && m.cfg.XDPMode == XDPModeAuto {
		opts.Flags = link.XDPGenericMode
		if generic, genericErr := link.AttachXDP(opts); genericErr == nil {
			m.log.Printf("XDP: %s refuses the program in native mode (%v); attached in generic (skb) mode", m.ifName, err)
			l, err, m.xdpMode = generic, nil, XDPModeSKB
		}
	}
	if err != nil {
		if holder := xdpHolder(m.ifIndex); holder != "" {
			return fmt.Errorf("attach XDP to %s: held by %s: %w", m.ifName, holder, err)
		}
		return fmt.Errorf("attach XDP to %s: %w", m.ifName, m.orReplaced(err))
	}
	m.xdpLink, m.xdpLost = l, false
	return nil
}

type tcHook struct {
	title  string
	name   string
	attach ebpf.AttachType
	parent uint32
	link   *link.Link
}

func (m *Manager) tcHooks() []tcHook {
	return []tcHook{
		{hookTCIngress, "wafio_tc_ingress", ebpf.AttachTCXIngress, netlink.HANDLE_MIN_INGRESS, &m.tcIngressLink},
		{hookTCEgress, "wafio_tc_egress", ebpf.AttachTCXEgress, netlink.HANDLE_MIN_EGRESS, &m.tcEgressLink},
	}
}

// attachTC attaches the TC programs that are not attached yet, but for the hooks
// in skip.
func (m *Manager) attachTC(skip ...string) error {
	var errs []error
	for _, hook := range m.tcHooks() {
		if *hook.link != nil || m.legacyTC != nil && m.legacyTC.holds(hook.parent) || slices.Contains(skip, hook.title) {
			continue
		}
		prog := m.tcColl.Programs[hook.name]
		if prog == nil {
			return fmt.Errorf("TC program %q missing", hook.name)
		}
		attached, err := link.AttachTCX(link.TCXOptions{Program: prog, Attach: hook.attach, Interface: m.ifIndex})
		if err == nil {
			*hook.link = attached
			continue
		}
		m.log.Printf("TCX %s unavailable: %v; trying legacy clsact", hook.name, err)
		if m.legacyTC == nil {
			m.legacyTC = &legacyTCAttachment{ifIndex: m.ifIndex, logf: m.log.Printf}
		}
		if legacyErr := m.legacyTC.attach(hook.parent, prog); legacyErr != nil {
			errs = append(errs, fmt.Errorf("attach %s: TCX: %v; clsact: %w", hook.name, err, legacyErr))
		}
	}
	return m.orReplaced(errors.Join(errs...))
}

func (m *Manager) writeDefaultConfig() error {
	// One source for the defaults: the control plane delivers the same
	// values for a desired state without "config" (DefaultFullConfigAPI).
	def := DefaultFullConfigAPI()
	var cfg GlobalConfig
	cfg.FromAPI(def.Global)
	var key uint32
	if err := m.configMap.Update(key, &cfg, ebpf.UpdateAny); err != nil {
		return err
	}

	// Default rate config: 10k pps, 100Mbps, 1000 syn/s, all with burst.
	// SynPressurePPS: global pressure mode arms at 50k SYN/s aggregate,
	// far above legitimate traffic, far below a real distributed flood.
	var rateCfg RateConfig
	rateCfg.FromAPI(def.Rate)
	if m.rateConfigMap != nil {
		if err := m.rateConfigMap.Update(key, &rateCfg, ebpf.UpdateAny); err != nil {
			m.log.Printf("WARN: set default rate config: %v", err)
		}
	}

	// Default anomaly config: detect all, log only.
	var anomalyCfg AnomalyConfig
	anomalyCfg.FromAPI(def.Anomaly)
	if m.anomalyConfigMap != nil {
		if err := m.anomalyConfigMap.Update(key, &anomalyCfg, ebpf.UpdateAny); err != nil {
			m.log.Printf("WARN: set default anomaly config: %v", err)
		}
	}

	// Default port policy config: disabled, allow-all (safe start).
	portPolicyCfg := PortPolicyConfig{
		Enabled:        0,
		DefaultIngress: 0, // allow-all
		DefaultEgress:  0, // allow-all
	}
	if m.portPolicyCfgMap != nil {
		if err := m.portPolicyCfgMap.Update(key, &portPolicyCfg, ebpf.UpdateAny); err != nil {
			m.log.Printf("WARN: set default port policy config: %v", err)
		}
	}

	return nil
}

func (m *Manager) cleanup() {
	if m.xdpLink != nil {
		_ = m.xdpLink.Close() // detach on shutdown; the kernel drops the link with its fd
		m.xdpLink = nil
	}
	if m.tcIngressLink != nil {
		_ = m.tcIngressLink.Close() // detach on shutdown; the kernel drops the link with its fd
		m.tcIngressLink = nil
	}
	if m.tcEgressLink != nil {
		_ = m.tcEgressLink.Close() // detach on shutdown; the kernel drops the link with its fd
		m.tcEgressLink = nil
	}
	if m.legacyTC != nil {
		if err := m.legacyTC.close(); err != nil {
			m.log.Printf("WARN: legacy TC cleanup: %v", err)
		}
		m.legacyTC = nil
	}
	if m.xdpColl != nil {
		m.xdpColl.Close()
		m.xdpColl = nil
	}
	m.xdpUnfiltered, m.xdpLost = nil, false
	if m.tcColl != nil {
		m.tcColl.Close()
		m.tcColl = nil
	}
	m.resetSamplesLocked()

	m.configMap = nil
	m.allow4Map = nil
	m.allow6Map = nil
	m.allowScopesMap = nil
	m.block4Map = nil
	m.block6Map = nil
	m.jailMap = nil
	m.rateConfigMap = nil
	m.rateStateMap = nil
	m.synStateMap = nil
	m.conntrackMap = nil
	m.conntrackInMap = nil
	m.geoipMap = nil
	m.geoBlockedMap = nil
	m.geoCIDR4Map = nil
	m.geoCIDR6Map = nil
	m.geoConfigMap = nil
	m.geoLocal4Map = nil
	m.geoLocal6Map = nil
	m.geoState = GeoRangeState{}
	m.metricsMap = nil
	m.eventsMap = nil
	m.portscanMap = nil
	m.portscanCfgMap = nil
	m.bandwidthMap = nil
	m.anomalyConfigMap = nil
	m.portPolicyMap = nil
	m.portPolicyCfgMap = nil
	m.egressBlocklistMap = nil
	m.egressSubnetV4Map = nil
	m.egressSubnetV6Map = nil
	m.cpEndpointsMap = nil
	m.agentUIDsMap = nil
	m.stateFullMap = nil
	m.lockoutExemptions = false
	m.cpPort = 0
}

// resetSamplesLocked drops what was read from the maps that are gone: the next
// start counts from zero.
func (m *Manager) resetSamplesLocked() {
	m.perfReader = nil
	m.prune = [3]pruneState{}
	m.prevMetrics, m.prevMetricsAt = nil, time.Time{}
	m.lastMetricsMu.Lock()
	m.lastMetrics = nil
	m.lastMetricsMu.Unlock()
	m.capMu.Lock()
	m.capSample, m.capAt = nil, time.Time{}
	m.capMu.Unlock()
	m.fullTrack.mu.Lock()
	m.fullTrack.state = nil
	m.fullTrack.mu.Unlock()
}

func ntohs(v uint16) uint16 {
	return (v>>8)&0xff | (v&0xff)<<8
}
