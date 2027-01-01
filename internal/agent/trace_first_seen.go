package agent

import (
	"hash/maphash"
	"log"
	"sync"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// An event that is the first of its kind lately carries first_seen, so that the forwarding filter
// lets it through for the control plane's list of what each service does. The marks are bounded and
// kept in memory: after a restart every entry is marked again, at these rates. The limit of a day
// is the only one of starts: a program that runs once in the minutes after a restart is marked.
const (
	firstSeenEntries   = 16384          // entries of all services remembered
	firstSeenFor       = 24 * time.Hour // after which an entry is marked again
	firstSeenPerDay    = 65             // marks for one service and question in a day
	firstSeenPerMinute = 600            // marks of connections and writes on the host in a minute
	// The control plane reports a write each time until somebody accepts it, and an event without a
	// mark may not reach it: so writes are marked again after a minute. A service can write as many
	// kinds in that minute as its list on the control plane holds.
	writeSeenFor       = time.Minute
	writeSeenPerMinute = 200
)

var traceMarks = newFirstSeen()

type firstSeen struct {
	mu            sync.Mutex
	seed          maphash.Seed
	sent          map[uint64]sentEntry // by hash of the entry, which is the number of its mark
	days          map[uint64]markCount // by hash of service and question; of a minute for writes
	minute        markCount
	swept, logged time.Time
}

type sentEntry struct {
	at, until time.Time // at: zero when not counted in a minute
	event     uint64    // hash of the id of the event that carries the mark
	day       uint64
}

type markCount struct {
	from, until time.Time
	n           int
}

// A write that was refused and one that was not are marked apart: the first says "tried to".
type markKey struct {
	tracefilter.ListKey
	refused bool
}

func newFirstSeen() *firstSeen {
	return &firstSeen{seed: maphash.MakeSeed(), sent: map[uint64]sentEntry{}, days: map[uint64]markCount{}}
}

// listed reports an event whose entry the agent marks: what runs, connects or is written. A start
// is listed from its successful return, which names the file that runs, not from the attempt.
func listed(e *wafebpf.TraceEvent) bool {
	// An alert or a simulated kill lets the program run; a kill or a block stops it.
	if e.Action == wafebpf.ActionKill || e.Action == wafebpf.ActionBlock || e.OutcomeUpdate {
		return false
	}
	switch e.EventName {
	case "exec_exit":
		return e.RetVal == 0
	case "connect":
		return e.Port != 0
	case "openat":
		return e.Flags&(3|64|512) != 0
	}
	return e.EventName == "rename"
}

// listEntry is the entry e belongs to, by what the control plane will read of it.
func listEntry(e *wafebpf.TraceEvent, exePath, asked, unit string) (tracefilter.ListKey, bool) {
	return tracefilter.ListEntry(&tracefilter.TraceEventPayload{
		EventName: e.EventName, Comm: e.Comm, Filename: e.Filename, Args: e.Args,
		Flags: int64(e.Flags), RetVal: int(e.RetVal), UID: int(e.UID), Action: int(e.Action),
		Addr: e.Addr, Port: int(e.Port), AddrFamily: int(e.AddrFamily),
		ExePath: exePath, AskedPath: asked, Unit: unit, ContainerImage: e.ContainerImage,
	})
}

func markKeyOf(e *wafebpf.TraceEvent, exePath, asked, unit string) (markKey, bool) {
	entry, ok := listEntry(e, exePath, asked, unit)
	return markKey{entry, entry.Question == tracefilter.QuestionWrite && e.RetVal < 0}, ok
}

// claim is the number of e's mark, 0 when e is not to be marked. The same event gets the same
// answer again, as it is asked on its way into the queue and when it is encoded.
func (f *firstSeen) claim(e *wafebpf.TraceEvent, exePath, asked, unit string, now time.Time) uint64 {
	if unit == "" || !listed(e) {
		return 0
	}
	key, ok := markKeyOf(e, exePath, asked, unit)
	if !ok {
		return 0
	}
	lasts, most, start := firstSeenFor, firstSeenPerDay, key.Question == tracefilter.QuestionStart
	if key.Question == tracefilter.QuestionWrite {
		lasts, most = writeSeenFor, writeSeenPerMinute
	}
	mark := f.number(key)
	event := maphash.String(f.seed, e.EventID)
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.sent[mark]; ok && now.Before(s.until) {
		if s.event == event {
			return mark
		}
		return 0
	}
	key.Target = ""
	s := sentEntry{at: now, until: now.Add(lasts), event: event, day: maphash.Comparable(f.seed, key)}
	day := f.days[s.day]
	if !now.Before(day.until) {
		day = markCount{from: now, until: now.Add(lasts)}
	}
	if now.Sub(f.minute.from) >= time.Minute {
		f.minute = markCount{from: now}
	}
	if day.n >= most || !start && f.minute.n >= firstSeenPerMinute || !f.room(mark, now) {
		return 0
	}
	day.n++
	if start {
		s.at = time.Time{}
	} else {
		f.minute.n++
	}
	f.days[s.day], f.sent[mark] = day, s
	return mark
}

func (f *firstSeen) number(key markKey) uint64 { return maphash.Comparable(f.seed, key) | 1 }

// claimQueued is claim for an event that got the mark queued on its way into the queue. That one is
// taken back when the event, its program known by now, is of another entry.
func (f *firstSeen) claimQueued(queued uint64, e *wafebpf.TraceEvent, exePath, asked, unit string, now time.Time) uint64 {
	if queued != 0 {
		if key, ok := markKeyOf(e, exePath, asked, unit); !ok || f.number(key) != queued {
			f.release(queued)
		}
	}
	return f.claim(e, exePath, asked, unit, now)
}

// room reports whether mark can be remembered, forgetting what has run out when the table is full.
func (f *firstSeen) room(mark uint64, now time.Time) bool {
	if _, known := f.sent[mark]; known || len(f.sent) < firstSeenEntries {
		return true
	}
	if now.Sub(f.swept) >= time.Minute {
		f.swept = now
		for k, s := range f.sent {
			if !now.Before(s.until) {
				delete(f.sent, k)
			}
		}
		for k, day := range f.days {
			if !now.Before(day.until) {
				delete(f.days, k)
			}
		}
	}
	if len(f.sent) < firstSeenEntries {
		return true
	}
	if now.Sub(f.logged) >= time.Hour {
		f.logged = now
		log.Printf("[ebpf-grpc] %d entries of services were marked in the last day, the most kept: no further ones are marked", firstSeenEntries)
	}
	return false
}

// release takes back the marks of events that were dropped before they were sent, so that the
// next event of each entry is marked.
func (f *firstSeen) release(marks ...uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, mark := range marks {
		s, ok := f.sent[mark]
		if !ok {
			continue
		}
		delete(f.sent, mark)
		if day, ok := f.days[s.day]; ok && day.n > 0 {
			day.n--
			f.days[s.day] = day
		}
		if f.minute.n > 0 && !s.at.Before(f.minute.from) {
			f.minute.n--
		}
	}
}
