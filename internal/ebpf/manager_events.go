//go:build linux

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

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
	var loss lossLog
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
			if n, ok := loss.note(time.Now(), record.LostSamples); ok {
				m.log.Printf("perf lost %d samples", n)
			}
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

		m.recordEvent(event)

		// Non-blocking send to channel (for streaming consumers).
		select {
		case m.events <- event:
		default:
		}
	}
}

// perfLossLogEvery spaces the log lines about lost perf samples; the status
// counter has every one.
const perfLossLogEvery = 10 * time.Second

// lossLog adds up lost samples between two log lines.
type lossLog struct {
	last    time.Time
	pending uint64
}

// note records n lost samples and returns the sum to log, if a line is due.
func (l *lossLog) note(now time.Time, n uint64) (uint64, bool) {
	l.pending += n
	if !l.last.IsZero() && now.Sub(l.last) < perfLossLogEvery {
		return 0, false
	}
	sum := l.pending
	l.last, l.pending = now, 0
	return sum, true
}

// recordEvent stores event in the recent ring for API reads and in the push
// queue for the telemetry loop.
func (m *Manager) recordEvent(event Event) {
	m.recentEventsMu.Lock()
	m.recentEvents.push(event)
	m.recentEventsMu.Unlock()
	m.pushQueue.push(event)
}

// PendingEvents is the number of firewall events waiting for
// DrainRecentEvents (the telemetry loop sends early once a batch is full).
func (m *Manager) PendingEvents() int { return m.pushQueue.len() }

// DrainRecentEvents removes and returns up to limit pending events, oldest
// first, for the push loop. It is the only reader of the push queue: every
// local API read uses the recent ring.
func (m *Manager) DrainRecentEvents(limit int) []Event {
	if limit <= 0 {
		limit = 100
	}
	return m.pushQueue.drain(limit)
}

// GetRecentEvents returns the most recent events from the ring buffer,
// newest first, without removing them, for snapshot and polling APIs.
func (m *Manager) GetRecentEvents(limit int) []Event {
	if limit <= 0 {
		limit = 100
	}
	m.recentEventsMu.Lock()
	defer m.recentEventsMu.Unlock()
	var out []Event
	m.recentEvents.newestFirst(func(e *Event) bool {
		out = append(out, *e)
		return len(out) < limit
	})
	return out
}

// RecentEventsEnd is the cursor that reads only events recorded from now on.
func (m *Manager) RecentEventsEnd() uint64 {
	m.recentEventsMu.Lock()
	defer m.recentEventsMu.Unlock()
	return m.recentEvents.end()
}

// RecentEventsSince returns up to limit events recorded after cursor, oldest
// first, without removing them, and the cursor for the next call. Every
// stream client keeps its own cursor, so each sees each event once. skipped
// counts the events the ring overwrote before the client read them.
func (m *Manager) RecentEventsSince(cursor uint64, limit int) (events []Event, next, skipped uint64) {
	m.recentEventsMu.Lock()
	defer m.recentEventsMu.Unlock()
	return m.recentEvents.since(cursor, limit)
}
