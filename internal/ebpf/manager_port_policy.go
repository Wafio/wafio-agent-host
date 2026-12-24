//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// GetPortPolicyConfig reads the port policy global config from BPF map.
func (m *Manager) GetPortPolicyConfig() (*PortPolicyConfigAPI, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.portPolicyCfgMap == nil {
		return nil, fmt.Errorf("port policy config map not loaded")
	}
	var key uint32
	var val PortPolicyConfig
	if err := m.portPolicyCfgMap.Lookup(key, &val); err != nil {
		// Not configured yet: return defaults.
		return &PortPolicyConfigAPI{
			Enabled:        false,
			DefaultIngress: "allow",
			DefaultEgress:  "allow",
		}, nil
	}
	api := portPolicyConfigToAPI(val)
	return &api, nil
}

// portPolicyConfigToAPI spells the kernel record of the port policy config the
// way the API does.
func portPolicyConfigToAPI(val PortPolicyConfig) PortPolicyConfigAPI {
	api := PortPolicyConfigAPI{
		Enabled:        val.Enabled != 0,
		DefaultIngress: "allow",
		DefaultEgress:  "allow",
	}
	if val.DefaultIngress == 1 {
		api.DefaultIngress = "deny"
	}
	if val.DefaultEgress == 1 {
		api.DefaultEgress = "deny"
	}
	api.OtherProtocolsIngress = otherProtocolsName(val.Pad)
	api.OtherProtocolsEgress = otherProtocolsName(val.Pad >> 8)
	if val.Pad>>16&0xff == cpEgressAgents {
		api.ControlPlaneEgress = hostpolicy.ControlPlaneEgressAgentsOnly
	}
	return api
}

// otherProtocolsMode is OTHER_PROTO_* of a mode for protocols without ports, allow
// for one that is absent.
func otherProtocolsMode(s string) uint32 {
	switch s {
	case hostpolicy.OtherProtocolsEssential:
		return 1
	case hostpolicy.OtherProtocolsDeny:
		return 2
	}
	return 0
}

// otherProtocolsName spells the mode in the low byte of v, "" for allow, which is how
// a configuration without the field reads.
func otherProtocolsName(v uint32) string {
	switch v & 0xff {
	case 1:
		return hostpolicy.OtherProtocolsEssential
	case 2:
		return hostpolicy.OtherProtocolsDeny
	}
	return ""
}

// portActionName spells a port policy action: 0 allow, 2 log, anything else
// drop.
func portActionName(action uint32) string {
	switch action {
	case 0:
		return "allow"
	case 2:
		return "log"
	}
	return "drop"
}

// UpdatePortPolicyConfig writes the port policy global config to BPF map.
func (m *Manager) UpdatePortPolicyConfig(api PortPolicyConfigAPI) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.portPolicyCfgMap == nil {
		return fmt.Errorf("port policy config map not loaded")
	}
	if api.Enabled && api.DefaultIngress == "deny" && m.tcEgressLink == nil &&
		(m.legacyTC == nil || !m.legacyTC.attached(netlink.HANDLE_MIN_EGRESS)) {
		return fmt.Errorf("ingress deny requires an attached TC egress hook for outbound return traffic")
	}
	val := PortPolicyConfig{}
	if api.Enabled {
		val.Enabled = 1
	}
	if api.DefaultIngress == "deny" {
		val.DefaultIngress = 1
	}
	if api.DefaultEgress == "deny" {
		val.DefaultEgress = 1
	}
	val.Pad = otherProtocolsMode(api.OtherProtocolsIngress) | otherProtocolsMode(api.OtherProtocolsEgress)<<8
	if val.Pad != 0 && !m.otherProtocolsSupportedLocked() {
		m.log.Printf("WARN: the loaded eBPF objects do not apply the mode for protocols without ports: a default deny passes them all (update the objects with the agent)")
	}
	if api.ControlPlaneEgress == hostpolicy.ControlPlaneEgressAgentsOnly {
		val.Pad |= cpEgressAgents << 16
		if m.agentUIDsMap == nil {
			m.log.Printf("WARN: the loaded eBPF objects let every process reach the control plane, the policy only the agents (update the objects with the agent)")
		}
	}
	var key uint32
	return m.portPolicyCfgMap.Update(key, &val, ebpf.UpdateAny)
}

// protoStringToNum converts "tcp"/"udp"/"any", or the protocol of a rule with
// port 0, to its number.
func protoStringToNum(s string) uint8 {
	switch s {
	case "tcp":
		return 6
	case "udp":
		return 17
	default:
		n, _ := hostpolicy.RuleProtocolNumber(s)
		return n
	}
}

// protoNumToString is the reverse of protoStringToNum.
func protoNumToString(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 0:
		return "any"
	default:
		return hostpolicy.RuleProtocolName(p)
	}
}

// directionStringToNum converts "ingress"/"egress"/"both" → direction constant.
func directionStringToNum(s string) uint8 {
	switch s {
	case "egress":
		return PortDirEgress
	case "both":
		return PortDirBoth
	default:
		return PortDirIngress
	}
}

// directionNumToString converts direction constant → string.
func directionNumToString(d uint8) string {
	switch d {
	case PortDirEgress:
		return "egress"
	case PortDirBoth:
		return "both"
	default:
		return "ingress"
	}
}

// AddPortPolicy adds a port policy rule to the BPF map.
func (m *Manager) AddPortPolicy(api PortPolicyAPI) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.portPolicyMap == nil {
		return fmt.Errorf("port policy map not loaded")
	}
	// Unknown action/proto/direction strings are refused, never mapped to
	// DROP or "any": a rule must do exactly what it says.
	if err := ValidatePortPolicyRule(api); err != nil {
		return err
	}
	key := PortPolicyKey{
		Port:      api.Port,
		Proto:     protoStringToNum(api.Proto),
		Direction: directionStringToNum(api.Direction),
	}
	api.TTLMs = min(api.TTLMs, maxTTLMs)
	// Expiry exactly as the lockout guard reads it (PortPolicyDeadline):
	// expires_at is honoured, not only ttl_ms, and a rule
	// already past it empties its slot instead of being written permanent.
	deadline, expiring, expired := PortPolicyDeadline(api, time.Now())
	if expired {
		if err := m.portPolicyMap.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
		return nil
	}
	now := m.ktimeNow()
	val := PortPolicyVal{AddedNs: now}
	if expiring {
		val.ExpiresNs = m.wallToKtime(deadline.UnixNano())
		if val.ExpiresNs <= now {
			val.ExpiresNs = now + 1
		}
	}
	switch api.Action {
	case "allow":
		val.Action = 0 // ACTION_ALLOW
	case "log":
		val.Action = 2 // ACTION_LOG
	case "drop":
		val.Action = 1 // ACTION_DROP
	}
	// Preserve hit_count across desired-state syncs
	var existing PortPolicyVal
	if err := m.portPolicyMap.Lookup(key, &existing); err == nil {
		val.HitCount = existing.HitCount
	}
	return m.portPolicyMap.Update(key, &val, ebpf.UpdateAny)
}

// RemovePortPolicy removes a port policy rule from the BPF map.
func (m *Manager) RemovePortPolicy(port uint16, proto, direction string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.portPolicyMap == nil {
		return fmt.Errorf("port policy map not loaded")
	}
	key := PortPolicyKey{
		Port:      port,
		Proto:     protoStringToNum(proto),
		Direction: directionStringToNum(direction),
	}
	return m.portPolicyMap.Delete(key)
}

// ListPortPolicies iterates the port policy map and returns decoded entries.
func (m *Manager) ListPortPolicies(limit int) ([]PortPolicyAPI, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.portPolicyMap == nil {
		return nil, fmt.Errorf("port policy map not loaded")
	}
	if limit <= 0 {
		limit = 500
	}
	var policies []PortPolicyAPI
	var key PortPolicyKey
	var val PortPolicyVal
	iter := m.portPolicyMap.Iterate()
	for iter.Next(&key, &val) && len(policies) < limit {
		p := PortPolicyAPI{
			Port:      key.Port,
			Proto:     protoNumToString(key.Proto),
			Direction: directionNumToString(key.Direction),
			Action:    portActionName(val.Action),
			HitCount:  val.HitCount,
		}
		if val.AddedNs > 0 {
			p.AddedAt = m.bpfTimeToWall(val.AddedNs).Format(time.RFC3339)
		}
		if val.ExpiresNs > 0 {
			p.ExpiresAt = m.bpfTimeToWall(val.ExpiresNs).Format(time.RFC3339)
		}
		policies = append(policies, p)
	}
	return policies, iter.Err()
}
