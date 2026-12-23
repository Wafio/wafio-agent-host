//go:build linux

package ebpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/cilium/ebpf"
)

func (m *Manager) metricsPollerLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(time.Duration(m.cfg.MetricsPollMs) * time.Millisecond)
	defer ticker.Stop()

	ticks := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.pruneDetectionState()
			if ticks++; ticks%mapSampleEveryTicks == 0 {
				m.sampleMaps(time.Now())
			}
			if ticks%agentUIDsEveryTicks == 0 {
				m.refreshAgentUIDs("/proc")
			}
			snap, err := m.readRawMetrics()
			if err != nil {
				continue
			}
			now := time.Now()
			metrics := &Metrics{
				RxPackets:           snap.RxPackets,
				RxBytes:             snap.RxBytes,
				TxPackets:           snap.TxPackets,
				TxBytes:             snap.TxBytes,
				DroppedPackets:      snap.DroppedPackets,
				DroppedBytes:        snap.DroppedBytes,
				RatelimitedPackets:  snap.RatelimitedPackets,
				SynfloodDrops:       snap.SynfloodDrops,
				BlocklistDrops:      snap.BlocklistDrops,
				AllowlistPasses:     snap.AllowlistPasses,
				GeoblockDrops:       snap.GeoblockDrops,
				ConntrackEntries:    snap.ConntrackEntries,
				PortScanDrops:       snap.PortScanDrops,
				PortPolicyDrops:     snap.PortPolicyDrops,
				EgressIPDrops:       snap.EgressIPDrops,
				WouldDropPackets:    snap.WouldDropPackets,
				WouldDropBytes:      snap.WouldDropBytes,
				StateTableFull:      snap.StateTableFull,
				PacketParseFailures: snap.PacketParseFailures,
				SynPressureDrops:    snap.SynPressureDrops,
				Timestamp:           now,
			}

			if m.prevMetrics != nil && !m.prevMetricsAt.IsZero() {
				dt := now.Sub(m.prevMetricsAt).Seconds()
				if dt > 0 {
					dp := float64(snap.RxPackets - m.prevMetrics.RxPackets)
					db := float64(snap.RxBytes - m.prevMetrics.RxBytes)
					metrics.PPS = dp / dt
					metrics.BPS = db / dt
				}
			}
			total := snap.RxPackets + snap.TxPackets
			if total > 0 {
				metrics.DropRate = float64(snap.DroppedPackets) / float64(total) * 100
			}

			m.prevMetrics = snap
			m.prevMetricsAt = now

			m.lastMetricsMu.Lock()
			m.lastMetrics = metrics
			m.lastMetricsMu.Unlock()
		}
	}
}

// readRawMetrics reads per-CPU metrics and sums them.
func (m *Manager) readRawMetrics() (*MetricsVal, error) {
	if m.metricsMap == nil {
		return nil, fmt.Errorf("metrics map not loaded")
	}
	var key uint32
	var perCPU []MetricsVal
	if err := m.metricsMap.Lookup(key, &perCPU); err != nil {
		return nil, fmt.Errorf("metrics lookup: %w", err)
	}
	var sum MetricsVal
	for _, v := range perCPU {
		sum.RxPackets += v.RxPackets
		sum.RxBytes += v.RxBytes
		sum.TxPackets += v.TxPackets
		sum.TxBytes += v.TxBytes
		sum.DroppedPackets += v.DroppedPackets
		sum.DroppedBytes += v.DroppedBytes
		sum.RatelimitedPackets += v.RatelimitedPackets
		sum.SynfloodDrops += v.SynfloodDrops
		sum.BlocklistDrops += v.BlocklistDrops
		sum.AllowlistPasses += v.AllowlistPasses
		sum.GeoblockDrops += v.GeoblockDrops
		sum.ConntrackEntries += v.ConntrackEntries
		sum.PortScanDrops += v.PortScanDrops
		sum.PortPolicyDrops += v.PortPolicyDrops
		sum.EgressIPDrops += v.EgressIPDrops
		sum.WouldDropPackets += v.WouldDropPackets
		sum.WouldDropBytes += v.WouldDropBytes
		sum.StateTableFull += v.StateTableFull
		sum.PacketParseFailures += v.PacketParseFailures
		sum.SynPressureDrops += v.SynPressureDrops
	}
	return &sum, nil
}

// ReadMetrics returns the latest aggregated metrics snapshot.
func (m *Manager) ReadMetrics() (*Metrics, error) {
	m.lastMetricsMu.RLock()
	last := m.lastMetrics
	m.lastMetricsMu.RUnlock() // before m.mu: cleanup takes them the other way round
	if last == nil {
		// Compute on demand if poller hasn't run yet.
		m.mu.RLock()
		defer m.mu.RUnlock()
		raw, err := m.readRawMetrics()
		if err != nil {
			return nil, err
		}
		return &Metrics{
			RxPackets:           raw.RxPackets,
			RxBytes:             raw.RxBytes,
			TxPackets:           raw.TxPackets,
			TxBytes:             raw.TxBytes,
			DroppedPackets:      raw.DroppedPackets,
			DroppedBytes:        raw.DroppedBytes,
			RatelimitedPackets:  raw.RatelimitedPackets,
			SynfloodDrops:       raw.SynfloodDrops,
			BlocklistDrops:      raw.BlocklistDrops,
			AllowlistPasses:     raw.AllowlistPasses,
			GeoblockDrops:       raw.GeoblockDrops,
			ConntrackEntries:    raw.ConntrackEntries,
			PortScanDrops:       raw.PortScanDrops,
			PortPolicyDrops:     raw.PortPolicyDrops,
			EgressIPDrops:       raw.EgressIPDrops,
			WouldDropPackets:    raw.WouldDropPackets,
			WouldDropBytes:      raw.WouldDropBytes,
			StateTableFull:      raw.StateTableFull,
			PacketParseFailures: raw.PacketParseFailures,
			SynPressureDrops:    raw.SynPressureDrops,
			Timestamp:           time.Now(),
		}, nil
	}
	snap := *last
	return &snap, nil
}

const (
	// pruneVisitMax is how many entries of one detection map a tick reads, and
	// pruneDeleteMax where it stops freeing: the next tick goes on from there.
	pruneVisitMax  = 65536
	pruneDeleteMax = 4096
	pruneBatch     = 4096
)

// pruneState is where the prune of one detection map stands.
type pruneState struct {
	m      *ebpf.Map
	cursor ebpf.MapBatchCursor
}

// Reclaim a bounded batch of idle entries. A deletion can race a first packet
// after idle and reset its count; table-full telemetry reports lost coverage.
func (m *Manager) pruneDetectionState() {
	now := m.ktimeNow()
	var rate RateConfig
	var scan PortScanConfig
	if m.rateConfigMap == nil || m.portscanCfgMap == nil {
		return
	}
	if err := m.rateConfigMap.Lookup(uint32(0), &rate); err != nil {
		return
	}
	if err := m.portscanCfgMap.Lookup(uint32(0), &scan); err != nil {
		return
	}
	if rate.WindowNs == 0 {
		rate.WindowNs = 1_000_000_000
	}
	if scan.WindowNs == 0 {
		scan.WindowNs = 10_000_000_000
	}
	for i, table := range []struct {
		m      *ebpf.Map
		window uint64
	}{{m.rateStateMap, rate.WindowNs}, {m.synStateMap, rate.WindowNs}, {m.portscanMap, scan.WindowNs}} {
		if table.m == nil {
			continue
		}
		st := &m.prune[i]
		if st.m != table.m {
			*st = pruneState{m: table.m}
		}
		if err := st.step(now, 2*table.window); err != nil {
			m.log.Printf("detection state cleanup: %v", err)
		}
	}
}

// step deletes the entries idle for longer than idle among the next
// pruneVisitMax of the map. An entry starts with the time of its window.
func (st *pruneState) step(now, idle uint64) error {
	keys := make([]IPKey, pruneBatch)
	values := newByteArrays(st.m.ValueSize(), pruneBatch)
	at := reflect.ValueOf(values)
	for visited, freed := 0, 0; visited < pruneVisitMax && freed < pruneDeleteMax; {
		n, err := st.m.BatchLookup(&st.cursor, keys, values, nil)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			st.cursor = ebpf.MapBatchCursor{}
			return err
		}
		for i := range n {
			start := binary.LittleEndian.Uint64(at.Index(i).Slice(0, 8).Bytes())
			if now < start || now-start <= idle {
				continue
			}
			freed++
			if err := st.m.Delete(keys[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
		}
		visited += n
		if err != nil || n == 0 { // the end of the map: start over next tick
			st.cursor = ebpf.MapBatchCursor{}
			break
		}
	}
	return nil
}
