//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
)

// HostFirewallEnv reports what the lockout guard needs from this host: the
// SSH listeners, the control-plane port and whether the attached objects
// carry the reply and control-plane exemptions.
func (m *Manager) HostFirewallEnv() HostFirewallEnv {
	exemptions := m.Status().LockoutExemptions
	m.mu.RLock()
	port, expected := m.cpPort, m.cpExpected
	m.mu.RUnlock()
	return HostFirewallEnv{
		SSHPorts:             DetectSSHDPorts(),
		NamedSSHPorts:        NamedSSHPorts(),
		ControlPlanePort:     port,
		Exemptions:           exemptions,
		ControlPlaneUnpinned: expected && port == 0,
	}
}

// ExpectControlPlane records that this agent has a control plane, so the
// lockout guard knows an unpinned control-plane path may depend on DNS.
func (m *Manager) ExpectControlPlane() {
	m.mu.Lock()
	m.cpExpected = true
	m.mu.Unlock()
}

// SetControlPlaneEndpoints replaces the control-plane endpoints the dataplane
// never cuts. An empty list is refused: keeping the previous
// endpoints is safer than none when resolution fails.
func (m *Manager) SetControlPlaneEndpoints(endpoints []netip.AddrPort) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cpEndpointsMap == nil {
		if !m.running {
			return ErrNotRunning
		}
		return ErrNoControlPlaneMap
	}
	if len(endpoints) == 0 || len(endpoints) > maxCPEndpoints {
		return fmt.Errorf("control-plane endpoints: need 1..%d, got %d", maxCPEndpoints, len(endpoints))
	}
	want := make(map[CPEndpointKey]struct{}, len(endpoints))
	for _, ep := range endpoints {
		if !ep.IsValid() || ep.Port() == 0 || ep.Addr().Zone() != "" {
			return fmt.Errorf("control-plane endpoint %q invalid", ep.String())
		}
		want[CPEndpointKeyFrom(ep)] = struct{}{}
	}
	m.cpPort = endpoints[0].Port()
	// Add first, then remove stale keys: the live control-plane endpoint is
	// never absent from the map during the swap.
	one := uint32(1)
	for key := range want {
		if err := m.cpEndpointsMap.Update(key, &one, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("control-plane endpoints: %w", err)
		}
	}
	var stale []CPEndpointKey
	var key CPEndpointKey
	var val uint32
	iter := m.cpEndpointsMap.Iterate()
	for iter.Next(&key, &val) {
		if _, ok := want[key]; !ok {
			stale = append(stale, key)
		}
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("control-plane endpoints: %w", err)
	}
	for _, k := range stale {
		if err := m.cpEndpointsMap.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("control-plane endpoints: %w", err)
		}
	}
	return nil
}
