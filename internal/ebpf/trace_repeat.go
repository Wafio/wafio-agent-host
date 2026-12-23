package ebpf

import (
	"sync"
	"time"
)

// repeatWindow is how long the same thing about the same policy and process
// counts as a repeat.
const repeatWindow = time.Minute

// maxRepeatKeys bounds the memory of a repeatFilter.
const maxRepeatKeys = 1024

type repeatKey struct {
	policyID, pid uint32
	start         uint64
	line          string // the log format, or the policy or chain of an enforcement log entry
	// The kind of event of an enforcement log entry.
	eventType, severity uint32
}

type repeatSeen struct {
	since time.Time
	left  int
}

// repeatFilter tells the first of a key in a repeatWindow from its repeats.
type repeatFilter struct {
	mu   sync.Mutex
	seen map[repeatKey]repeatSeen
}

// note records one occurrence of k. It reports whether it is the first of its
// window and, for a first one, how many repeats the window before it had.
func (f *repeatFilter) note(k repeatKey, now time.Time) (first bool, left int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, known := f.seen[k]
	if known && now.Sub(s.since) < repeatWindow {
		s.left++
		f.seen[k] = s
		return false, 0
	}
	if !known && len(f.seen) >= maxRepeatKeys {
		for old, v := range f.seen {
			if now.Sub(v.since) >= repeatWindow {
				delete(f.seen, old)
			}
		}
		if len(f.seen) >= maxRepeatKeys {
			clear(f.seen) // too many to tell apart: start over
		}
	}
	if f.seen == nil {
		f.seen = make(map[repeatKey]repeatSeen)
	}
	f.seen[k] = repeatSeen{since: now}
	return true, s.left
}
