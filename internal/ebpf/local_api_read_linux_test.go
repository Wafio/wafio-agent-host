//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
)

// readTestChannel is one stream channel that reads a recent ring: the events
// ids are the firewall events' source ports, the trace ids the thread ids.
type readTestChannel struct {
	name   string
	frame  int // events a frame holds at most
	ring   int // events the recent ring holds
	record func(from, to int)
	end    func() uint64
	// read runs one send of the channel and returns the ids it wrote.
	read func(t *testing.T, cur *sseCursor) []int
	// queued is the length of the push queue; drained empties it.
	queued  func() int
	drained func() int
}

func readTestChannels() []readTestChannel {
	logger := log.New(io.Discard, "", 0)
	m := NewManager(ManagerConfig{}, logger)
	tm := NewTraceManager(TraceManagerConfig{}, logger)
	h := &SSEHandler{Manager: m, Trace: tm}
	return []readTestChannel{
		{
			name: "events", frame: 200, ring: 1000,
			record: func(from, to int) {
				for i := from; i < to; i++ {
					m.recordEvent(Event{SrcPort: uint16(i)})
				}
			},
			end: m.RecentEventsEnd,
			read: func(t *testing.T, cur *sseCursor) []int {
				var ids []int
				for _, data := range sseSend(t, func(w *bufio.Writer, seq *uint64) { h.sendEvents(w, seq, cur) }) {
					var frame struct {
						Events []Event `json:"events"`
						Count  int     `json:"count"`
					}
					if err := json.Unmarshal([]byte(data), &frame); err != nil || frame.Count != len(frame.Events) {
						t.Fatalf("events frame %q: %v", data, err)
					}
					for _, e := range frame.Events {
						ids = append(ids, int(e.SrcPort))
					}
				}
				return ids
			},
			queued:  m.PendingEvents,
			drained: func() int { return len(m.DrainRecentEvents(1 << 20)) },
		},
		{
			name: "trace", frame: 500, ring: 5000,
			record: func(from, to int) {
				for i := from; i < to; i++ {
					tm.events.record(TraceEvent{TID: uint32(i), Category: "process"}, "process")
				}
			},
			end: tm.RecentTraceEnd,
			read: func(t *testing.T, cur *sseCursor) []int {
				var ids []int
				for _, data := range sseSend(t, func(w *bufio.Writer, seq *uint64) { h.sendTrace(w, seq, cur) }) {
					var frame []TraceEvent
					if err := json.Unmarshal([]byte(data), &frame); err != nil {
						t.Fatalf("trace frame %q: %v", data, err)
					}
					for _, e := range frame {
						ids = append(ids, int(e.TID))
					}
				}
				return ids
			},
			queued:  tm.QueuedEvents,
			drained: func() int { return len(tm.DrainRecentTraceEvents(1 << 20)) },
		},
	}
}

// sseSend runs send against a buffer and returns the data line of each frame.
func sseSend(t *testing.T, send func(w *bufio.Writer, seq *uint64)) []string {
	t.Helper()
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	var seq uint64
	send(w, &seq)
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	var data []string
	for _, line := range strings.Split(buf.String(), "\n") {
		if v, ok := strings.CutPrefix(line, "data: "); ok {
			data = append(data, v)
		}
	}
	return data
}

func idRange(from, to int) []int {
	ids := make([]int, 0, to-from)
	for i := from; i < to; i++ {
		ids = append(ids, i)
	}
	return ids
}

// An events or trace read takes nothing from the queue the push client
// sends: the telemetry loop still delivers every event, once.
func TestStreamReadLeavesSendQueue(t *testing.T) {
	for _, c := range readTestChannels() {
		t.Run(c.name, func(t *testing.T) {
			cur := sseCursor{pos: c.end()}
			c.record(0, 5)
			if got := c.read(t, &cur); !slices.Equal(got, idRange(0, 5)) {
				t.Fatalf("read %v, want 0..4", got)
			}
			if n := c.queued(); n != 5 {
				t.Fatalf("queue holds %d after the read, want 5", n)
			}
			if got := c.read(t, &cur); got != nil {
				t.Fatalf("second read repeated %v", got)
			}
			if n := c.drained(); n != 5 {
				t.Fatalf("push client drained %d, want 5", n)
			}
		})
	}
}

// Every client reads each event once, oldest first, a frame at a time, and
// the clients do not take events from each other.
func TestStreamCursorsAreIndependent(t *testing.T) {
	for _, c := range readTestChannels() {
		t.Run(c.name, func(t *testing.T) {
			a, b := sseCursor{pos: c.end()}, sseCursor{pos: c.end()}
			total := c.frame*2 + c.frame/2
			c.record(0, total)
			late := sseCursor{pos: c.end()}
			c.record(total, total+10)

			var seen []int
			for _, want := range []int{c.frame, c.frame, c.frame/2 + 10} {
				got := c.read(t, &a)
				if len(got) != want {
					t.Fatalf("frame of %d events, want %d", len(got), want)
				}
				seen = append(seen, got...)
			}
			if !slices.Equal(seen, idRange(0, total+10)) {
				t.Fatalf("client a saw %d events out of order or repeated", len(seen))
			}
			if got := c.read(t, &a); got != nil {
				t.Fatalf("client a read %v past the end", got)
			}

			seen = nil
			for range 3 {
				seen = append(seen, c.read(t, &b)...)
			}
			if !slices.Equal(seen, idRange(0, total+10)) {
				t.Fatalf("client b saw %d events, not the same as client a", len(seen))
			}
			if got := c.read(t, &late); !slices.Equal(got, idRange(total, total+10)) {
				t.Fatalf("a client that connected later read %v, want only the 10 new events", got)
			}
		})
	}
}

// A client that falls behind the ring skips what was overwritten and counts it.
func TestStreamCursorAfterOverwrite(t *testing.T) {
	for _, c := range readTestChannels() {
		t.Run(c.name, func(t *testing.T) {
			cur := sseCursor{pos: c.end()}
			c.record(0, c.ring+100)

			var seen []int
			for got := c.read(t, &cur); got != nil; got = c.read(t, &cur) {
				seen = append(seen, got...)
			}
			if !slices.Equal(seen, idRange(100, c.ring+100)) {
				t.Fatalf("saw %d events, want the %d the ring still held", len(seen), c.ring)
			}
			if cur.skipped != 100 {
				t.Fatalf("skipped %d, want 100", cur.skipped)
			}
			if n := c.queued(); n != c.ring+100 {
				t.Fatalf("push queue holds %d, want %d", n, c.ring+100)
			}
		})
	}
}

// A connection that falls behind a ring is logged at the first overwrite and
// not again, so a client left open through a flood shows in the log while it
// runs.
func TestStreamLogsTheFirstOverwriteOnce(t *testing.T) {
	for _, c := range readTestChannels() {
		t.Run(c.name, func(t *testing.T) {
			var buf bytes.Buffer
			prev := log.Writer()
			log.SetOutput(&buf)
			t.Cleanup(func() { log.SetOutput(prev) })

			cur := sseCursor{pos: c.end()}
			c.record(0, c.ring+100)
			c.read(t, &cur)
			if n := strings.Count(buf.String(), "fell behind"); n != 1 || !strings.Contains(buf.String(), "overwrote 100 events") {
				t.Fatalf("log after the first overwrite = %q, want one line naming 100 events", buf.String())
			}
			buf.Reset()
			c.record(c.ring+100, 2*c.ring+200)
			c.read(t, &cur)
			if cur.skipped <= 100 || buf.Len() != 0 {
				t.Fatalf("skipped %d, log %q: the second overwrite must count but not log", cur.skipped, buf.String())
			}
		})
	}
}

// GET /api/ebpf/trace/events without min_severity returns the recent events
// and leaves the push queue to the telemetry loop.
func TestTraceEventsRouteDoesNotDrain(t *testing.T) {
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	for i := 0; i < 3; i++ {
		tm.events.record(TraceEvent{TID: uint32(i), Category: "process"}, "process")
	}
	h := &TraceFastHTTPHandler{Trace: tm}
	get := func(query string) []uint32 {
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetMethod("GET")
		ctx.Request.SetRequestURI("/api/ebpf/trace/events" + query)
		if !h.Handle(&ctx) || ctx.Response.StatusCode() != fasthttp.StatusOK {
			t.Fatalf("GET %s: status %d", query, ctx.Response.StatusCode())
		}
		var events []TraceEvent
		if err := json.Unmarshal(ctx.Response.Body(), &events); err != nil {
			t.Fatal(err)
		}
		tids := make([]uint32, len(events))
		for i, e := range events {
			tids[i] = e.TID
		}
		return tids
	}

	for range 2 {
		if got := get(""); !slices.Equal(got, []uint32{0, 1, 2}) {
			t.Fatalf("GET returned %v, want 0 1 2 on every call", got)
		}
	}
	// With a limit it is the newest events, oldest first, as with min_severity.
	if got := get("?limit=2"); !slices.Equal(got, []uint32{1, 2}) {
		t.Fatalf("GET limit=2 returned %v, want 1 2", got)
	}
	if n := tm.QueuedEvents(); n != 3 {
		t.Fatalf("push queue holds %d after the reads, want 3", n)
	}
	if got := tm.DrainRecentTraceEvents(10); len(got) != 3 {
		t.Fatalf("push client drained %d, want 3", len(got))
	}
}

type sseTestClient struct{ r *bufio.Reader }

func openStream(t *testing.T, url string) sseTestClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return sseTestClient{bufio.NewReader(resp.Body)}
}

// frame reads until a frame of the given event type arrives and returns its data.
func (c sseTestClient) frame(t *testing.T, event string) string {
	t.Helper()
	cur := ""
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			t.Fatalf("waiting for a %s frame: %v", event, err)
		}
		line = strings.TrimRight(line, "\n")
		if v, ok := strings.CutPrefix(line, "event: "); ok {
			cur = v
		}
		if v, ok := strings.CutPrefix(line, "data: "); ok && cur == event {
			return v
		}
	}
}

// A connection starts at the end of both rings: it gets neither the events
// recorded before it opened nor a share of the push queues, and two
// connections get the same new events.
func TestStreamConnectionStartsAtTheEnd(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	m := NewManager(ManagerConfig{}, logger)
	tm := NewTraceManager(TraceManagerConfig{}, logger)
	h := &SSEHandler{Manager: m, Trace: tm}
	for i := 0; i < 3; i++ {
		m.recordEvent(Event{SrcPort: uint16(i)})
		tm.events.record(TraceEvent{TID: uint32(i), Category: "process"}, "process")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &fasthttp.Server{Handler: func(ctx *fasthttp.RequestCtx) { h.Handle(ctx) }}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	url := "http://" + ln.Addr().String() + "/api/ebpf/stream?channels=status,events,trace"
	clients := []sseTestClient{openStream(t, url), openStream(t, url)}
	for _, c := range clients {
		c.frame(t, "status") // the first frame follows the cursors being set
	}
	m.recordEvent(Event{SrcPort: 10})
	m.recordEvent(Event{SrcPort: 11})
	tm.events.record(TraceEvent{TID: 10, Category: "process"}, "process")
	tm.events.record(TraceEvent{TID: 11, Category: "process"}, "process")

	for i, c := range clients {
		var fw struct{ Events []Event }
		if err := json.Unmarshal([]byte(c.frame(t, "events")), &fw); err != nil || len(fw.Events) != 2 || fw.Events[0].SrcPort != 10 || fw.Events[1].SrcPort != 11 {
			t.Fatalf("client %d events frame %+v: %v", i, fw, err)
		}
		var tr []TraceEvent
		if err := json.Unmarshal([]byte(c.frame(t, "trace")), &tr); err != nil || len(tr) != 2 || tr[0].TID != 10 || tr[1].TID != 11 {
			t.Fatalf("client %d trace frame %+v: %v", i, tr, err)
		}
	}
	if n, q := m.PendingEvents(), tm.QueuedEvents(); n != 5 || q != 5 {
		t.Fatalf("push queues hold %d firewall and %d trace events, want 5 each", n, q)
	}
}
