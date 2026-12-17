//go:build linux

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf/perf"
)

func (m *Manager) startPerfReader() error {
	if m.eventsMap == nil {
		return fmt.Errorf("events map not loaded")
	}
	rd, err := perf.NewReader(m.eventsMap, m.cfg.EventBufferSize*os.Getpagesize())
	if err != nil {
		return fmt.Errorf("perf reader: %w", err)
	}
	m.perfReader = rd
	return nil
}

func (m *Manager) perfReaderLoop(ctx context.Context) {
	defer m.wg.Done()
	if m.perfReader == nil {
		return
	}
	for {
		record, err := m.perfReader.Read()
		if err != nil {
			if errors.Is(err, perf.ErrClosed) {
				return
			}
			select {
			case <-ctx.Done():
				return
			default:
				m.log.Printf("perf read error: %v", err)
				continue
			}
		}
		if record.LostSamples > 0 {
			m.perfLostSamples.Add(record.LostSamples)
			m.log.Printf("perf lost %d samples", record.LostSamples)
			continue
		}
		ev, err := ParsePerfEvent(record.RawSample)
		if err != nil {
			m.decodeFailures.Add(1)
			continue
		}
		event := ev.ToEvent()

		// Convert bpf_ktime_get_ns (monotonic) to wall-clock time.
		event.Timestamp = m.bpfTimeToWall(ev.TimestampNs)

		// Store in ring buffer for API reads.
		m.recentEventsMu.Lock()
		m.recentEvents = append(m.recentEvents, event)
		if len(m.recentEvents) > m.maxRecentEvents {
			m.recentEvents = m.recentEvents[len(m.recentEvents)-m.maxRecentEvents:]
		}
		m.recentEventsMu.Unlock()
		// Queue for the destructive push drain (exactly-once delivery).
		m.pushQueue.push(event)

		// Non-blocking send to channel (for streaming consumers).
		select {
		case m.events <- event:
		default:
		}
	}
}

// DrainRecentEvents removes and returns up to limit pending events, oldest
// first — exactly-once delivery for the push loop.
// PendingEvents is the number of firewall events waiting for
// DrainRecentEvents (the telemetry loop sends early once a batch is full).
func (m *Manager) PendingEvents() int { return m.pushQueue.len() }

func (m *Manager) DrainRecentEvents(limit int) []Event {
	if limit <= 0 {
		limit = 100
	}
	return m.pushQueue.drain(limit)
}

// GetRecentEvents returns the most recent events from the ring buffer,
// newest first, NON-destructively — for snapshot/polling APIs.
func (m *Manager) GetRecentEvents(limit int) []Event {
	if limit <= 0 {
		limit = 100
	}
	m.recentEventsMu.Lock()
	defer m.recentEventsMu.Unlock()
	n := len(m.recentEvents)
	if n == 0 {
		return nil
	}
	start := 0
	if n > limit {
		start = n - limit
	}
	// Return newest first.
	out := make([]Event, 0, n-start)
	for i := n - 1; i >= start; i-- {
		out = append(out, m.recentEvents[i])
	}
	return out
}
