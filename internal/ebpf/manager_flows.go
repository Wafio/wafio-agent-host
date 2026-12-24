//go:build linux

package ebpf

import (
	"fmt"

	"github.com/cilium/ebpf"
)

// flowTables lists the loaded tables of tracked flows.
func (m *Manager) flowTables() []*ebpf.Map {
	if m.conntrackInMap == nil {
		return []*ebpf.Map{m.conntrackMap}
	}
	return []*ebpf.Map{m.conntrackMap, m.conntrackInMap}
}

// ListConnections returns up to limit tracked flows. Either table fills at most
// half of the list while the other one has more.
func (m *Manager) ListConnections(limit int) ([]Connection, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.conntrackMap == nil {
		return nil, fmt.Errorf("conntrack map not loaded")
	}
	if limit <= 0 {
		limit = 100
	}
	var conns []Connection
	for _, table := range m.flowTables() {
		more, err := m.listFlows(table, limit)
		if err != nil {
			return append(conns, more...), err
		}
		if over := len(conns) + len(more) - limit; over > 0 {
			first := max(limit/2, limit-len(more))
			conns = conns[:min(len(conns), first)]
			more = more[:limit-len(conns)]
		}
		conns = append(conns, more...)
	}
	return conns, nil
}

func (m *Manager) listFlows(table *ebpf.Map, limit int) ([]Connection, error) {
	var conns []Connection
	var key ConnKey
	var val ConnVal
	now := m.ktimeNow()
	iter := table.Iterate()
	for iter.Next(&key, &val) && len(conns) < limit {
		if !connectionFresh(key.Proto, val.LastSeenNs, now) {
			continue
		}
		conns = append(conns, Connection{
			SrcIP:     key.Src.ToIP().String(),
			DstIP:     key.Dst.ToIP().String(),
			SrcPort:   ntohs(key.Sport),
			DstPort:   ntohs(key.Dport),
			Proto:     protoString(key.Proto),
			State:     tcpStateString(val.TCPState),
			FirstSeen: m.bpfTimeToWall(val.FirstSeenNs),
			LastSeen:  m.bpfTimeToWall(val.LastSeenNs),
			Packets:   val.Packets,
			Bytes:     val.Bytes,
		})
	}
	return conns, iter.Err()
}

// ListBandwidth reads per-IP bandwidth accounting from TC map.
func (m *Manager) ListBandwidth(limit int) ([]BandwidthEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.bandwidthMap == nil {
		return nil, fmt.Errorf("bandwidth map not loaded")
	}
	if limit <= 0 {
		limit = 100
	}
	var entries []BandwidthEntry
	var key IPKey
	var val BwState
	iter := m.bandwidthMap.Iterate()
	for iter.Next(&key, &val) && len(entries) < limit {
		entries = append(entries, BandwidthEntry{
			IP:             key.ToIP().String(),
			IngressBytes:   val.IngressBytes,
			EgressBytes:    val.EgressBytes,
			IngressPackets: val.IngressPackets,
			EgressPackets:  val.EgressPackets,
		})
	}
	return entries, iter.Err()
}
