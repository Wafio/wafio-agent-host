//go:build linux

package ebpf

import (
	"bytes"
	"fmt"
	"os"
	"time"

	"github.com/vishvananda/netlink"
)

// Status returns the current runtime status.
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := Status{
		PerfLostSamples: m.perfLostSamples.Load(),
		DecodeFailures:  m.decodeFailures.Load(),
		QueueDropped:    m.pushQueue.dropped(),
		QueueDepth:      m.pushQueue.len(),
		Running:         m.running && !m.xdpLost,
		Interface:       m.ifName,
		InterfaceIdx:    m.ifIndex,
		XDPAttached:     m.xdpLink != nil,
		TCIngress:       m.tcIngressLink != nil || m.legacyTC != nil && m.legacyTC.attached(netlink.HANDLE_MIN_INGRESS),
		TCEgress:        m.tcEgressLink != nil || m.legacyTC != nil && m.legacyTC.attached(netlink.HANDLE_MIN_EGRESS),
		XDPMode:         m.cfg.XDPMode.String(),
		PinPath:         m.cfg.PinPath,
	}
	if m.running {
		s.XDPMode = m.xdpMode.String()
	}
	s.EgressIPv6Supported = s.TCEgress && m.tcColl != nil && m.tcColl.Maps["wafio_packet_abi"] != nil
	s.GeoAllowSupported = m.geoConfigMap != nil && m.geoCIDR4Map != nil && m.geoCIDR6Map != nil
	s.AllowlistPortsSupported = m.allowlistPortsSupportedLocked()
	s.AllowlistScopedSkipped = m.allowlistScopedSkipped
	if m.running {
		s.GeoMode = m.liveGeoMode()
		s.GeoRangesV4, s.GeoRangesV6 = m.geoState.RangesV4, m.geoState.RangesV6
		s.GeoDegradedCode, s.GeoDegradedState, s.GeoDegradedMessage = m.geoDegradedCode, m.geoDegradedState, m.geoDegradedMessage
	}
	s.LockoutExemptions = m.lockoutExemptions && s.XDPAttached && s.TCEgress
	s.CoverageWarnings = m.coverageWarningsLocked(&s)
	if m.running {
		s.MapSizing = m.mapSizingStatus()
		if w := mapFullWarning(s.MapSizing, time.Now()); w != "" {
			s.CoverageWarnings = append(s.CoverageWarnings, w)
		}
		s.StartedAt = m.startedAt
		s.UptimeSeconds = time.Since(m.startedAt).Seconds()
	}
	if m.downReason != "" {
		m.addDownLocked(&s)
	}
	if kver, err := kernelVersion(); err == nil {
		s.KernelVersion = kver
	}
	// Live config and port policies come from the BPF maps (read without a
	// second lock since we already hold RLock).
	if m.running {
		s.Config = m.liveConfigLocked()
		s.PortPolicies = m.portPoliciesSnapshotLocked()
	}
	// Jailed addresses, read-only for the dashboard.
	if m.running && m.jailMap != nil {
		if jail, total, err := m.listJailLocked(statusJailEntries); err == nil {
			s.Jail = jail
			s.JailCount = total
		}
	}
	return s
}

// addDownLocked says in s that the firewall, or a part of it, is not in place,
// why, and when it is tried again. The reason is also a coverage warning, which
// control planes show without knowing the other two fields.
func (m *Manager) addDownLocked(s *Status) {
	s.DownReason, s.NextRetryAt = m.downReason, m.nextRetry
	note := func(what string) string {
		return fmt.Sprintf("%s: %s; next try at %s", what, m.downReason, m.nextRetry.UTC().Format(time.RFC3339))
	}
	if m.running {
		what := "kernel firewall is incomplete"
		if !s.Running {
			what = "kernel firewall is not running"
		}
		s.CoverageWarnings = append(s.CoverageWarnings, note(what))
		return
	}
	s.Interface = m.cfg.Interface
	// Nothing is attached: the notes on what the attached objects cannot do
	// would only hide this one.
	s.CoverageWarnings = []string{note("kernel firewall is not running")}
}

// coverageWarningsLocked lists what the attached objects and hooks cannot do,
// from the baseline notes down to the unattached TC hooks.
func (m *Manager) coverageWarningsLocked(s *Status) []string {
	warnings := append([]string(nil), BaselineCoverageNotes...)
	warnings = append(warnings, m.xdpUnfiltered...)
	if !s.EgressIPv6Supported {
		warnings = append(warnings, "IPv6 egress filtering unavailable on attached object")
	}
	if !s.LockoutExemptions {
		warnings = append(warnings, "attached objects lack the reply and control-plane exemptions; egress Deny All and wildcard blocklists are refused")
	}
	if m.xdpColl != nil && (m.allow4Map == nil || m.block4Map == nil) {
		warnings = append(warnings, "attached XDP object predates prefix IP lists; allowlist and blocklist changes are refused until the eBPF objects are updated")
	}
	if m.allowlistScopedSkipped > 0 {
		warnings = append(warnings, fmt.Sprintf("%d port-scoped allowlist entries are not enforced: the attached XDP object predates allowlist port scopes; update the eBPF objects with the agent", m.allowlistScopedSkipped))
	}
	if !s.TCIngress {
		warnings = append(warnings, "TC ingress is not attached")
	}
	if !s.TCEgress {
		warnings = append(warnings, "TC egress is not attached")
	}
	return warnings
}

// liveConfigLocked reads the global, rate and anomaly config out of the BPF
// maps; a map that is missing or unreadable leaves its section zero.
func (m *Manager) liveConfigLocked() *FullConfigAPI {
	cfg := &FullConfigAPI{}
	if m.configMap != nil {
		var key uint32
		var val GlobalConfig
		if err := m.configMap.Lookup(key, &val); err == nil {
			cfg.Global = val.ToAPI()
		}
	}
	if m.rateConfigMap != nil {
		var key uint32
		var val RateConfig
		if err := m.rateConfigMap.Lookup(key, &val); err == nil {
			cfg.Rate = val.ToAPI()
		}
	}
	if m.anomalyConfigMap != nil {
		var key uint32
		var val AnomalyConfig
		if err := m.anomalyConfigMap.Lookup(key, &val); err == nil {
			cfg.Anomaly = val.ToAPI()
		}
	}
	return cfg
}

// portPoliciesSnapshotLocked reads the port policy config and up to 500 rules
// for the status.
func (m *Manager) portPoliciesSnapshotLocked() *PortPoliciesSnapshot {
	snap := &PortPoliciesSnapshot{}
	if m.portPolicyCfgMap != nil {
		var key uint32
		var val PortPolicyConfig
		if err := m.portPolicyCfgMap.Lookup(key, &val); err == nil {
			snap.Config = portPolicyConfigToAPI(val)
		}
	}
	if m.portPolicyMap != nil {
		var pkey PortPolicyKey
		var pval PortPolicyVal
		iter := m.portPolicyMap.Iterate()
		for iter.Next(&pkey, &pval) && len(snap.Policies) < 500 {
			snap.Policies = append(snap.Policies, PortPolicyAPI{
				Port:      pkey.Port,
				Proto:     protoNumToString(pkey.Proto),
				Direction: directionNumToString(pkey.Direction),
				Action:    portActionName(pval.Action),
				HitCount:  pval.HitCount,
			})
		}
	}
	if snap.Policies == nil {
		snap.Policies = []PortPolicyAPI{}
	}
	snap.Count = len(snap.Policies)
	return snap
}

// GeoIPMaxEntries is the size of the wafio_geoip cache map, 0 while it is not
// loaded.
func (m *Manager) GeoIPMaxEntries() uint32 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.geoipMap == nil {
		return 0
	}
	return m.geoipMap.MaxEntries()
}

func kernelVersion() (string, error) {
	data, err := os.ReadFile("/proc/version")
	if err != nil {
		return "", err
	}
	// First line: "Linux version X.Y.Z ..."
	fields := bytes.Fields(data)
	if len(fields) >= 3 {
		return string(fields[2]), nil
	}
	return "", fmt.Errorf("unexpected /proc/version format")
}

// AllowlistPortsSupported reports whether the loaded XDP object matches
// allowlist port scopes (it has the wafio_allow_scopes marker and both allow
// tries). Without it a port-scoped entry is refused, never written as an
// entry that allows every port.
func (m *Manager) AllowlistPortsSupported() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.allowlistPortsSupportedLocked()
}

func (m *Manager) allowlistPortsSupportedLocked() bool {
	return m.allow4Map != nil && m.allow6Map != nil && m.allowScopesMap != nil
}

// OtherProtocolsSupported reports whether both loaded objects apply the mode for
// protocols without ports and port rules with port 0 (they have the
// wafio_other_proto marker).
func (m *Manager) OtherProtocolsSupported() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.otherProtocolsSupportedLocked()
}

func (m *Manager) otherProtocolsSupportedLocked() bool {
	return m.xdpColl != nil && m.xdpColl.Maps[mapOtherProto] != nil &&
		m.tcColl != nil && m.tcColl.Maps[mapOtherProto] != nil
}

// ControlPlaneEgressSupported reports whether the loaded TC object can limit the
// control plane to the agents.
func (m *Manager) ControlPlaneEgressSupported() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.agentUIDsMap != nil
}

// SetAllowlistScopedSkipped records how many port-scoped allowlist entries
// the last applied desired state carried that this object cannot enforce
// (Status.AllowlistScopedSkipped).
func (m *Manager) SetAllowlistScopedSkipped(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allowlistScopedSkipped = n
}

// InterfaceName is the interface the XDP program is attached to ("" when
// not running): allow mode admits private UDP sources from its subnets only.
func (m *Manager) InterfaceName() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ifName
}
