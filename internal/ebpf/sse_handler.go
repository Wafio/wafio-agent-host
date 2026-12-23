package ebpf

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/valyala/fasthttp"
)

// GET /api/ebpf/stream?channels=metrics,events,connections,...
//
// Supported channels:
//   metrics      – eBPF firewall metrics          (1s interval)
//   events       – firewall perf events            (1s interval)
//   connections  – conntrack table                  (3s interval)
//   bandwidth    – per-IP bandwidth data            (3s interval)
//   status       – combined eBPF + trace status     (5s interval)
//   trace        – runtime security trace events    (1s interval)
//   stats        – trace aggregate statistics       (3s interval)
//   enforcement  – enforcement audit log            (1s interval)
//
// Event types are multiplexed on one connection with monotonic sequence IDs
// (Last-Event-ID reconnection). A heartbeat comment goes out every tick, and a
// flush error ends the stream.
//
// The events and trace channels read the recent rings through a cursor kept
// per connection: a connection sees only events that arrive after it opens,
// each once and oldest first, and takes nothing from the queues the push
// client sends. A client that falls behind the ring misses what the ring
// overwrote; the stream logs it when the connection first falls behind and
// the count when the connection ends.

// SSEHandler serves Server-Sent Events for real-time eBPF data streaming.
type SSEHandler struct {
	Manager *Manager
	Trace   *TraceManager
	// AuthToken is the host-agent local API token; when non-empty
	// the stream (and its preflight) requires it.
	AuthToken string
}

// Handle dispatches SSE requests. Returns true if handled.
func (h *SSEHandler) Handle(ctx *fasthttp.RequestCtx) bool {
	path := string(ctx.Path())
	if path != "/api/ebpf/stream" {
		return false
	}
	if !requireLocalToken(ctx, h.AuthToken) {
		return true
	}

	if string(ctx.Method()) == "OPTIONS" {
		ctx.SetStatusCode(fasthttp.StatusNoContent)
		setCORSHeaders(ctx)
		return true
	}

	if string(ctx.Method()) != "GET" {
		ctx.SetStatusCode(fasthttp.StatusMethodNotAllowed)
		return true
	}

	channels := parseChannels(string(ctx.QueryArgs().Peek("channels")))
	if len(channels) == 0 {
		// default: subscribe to all available channels
		channels = allChannels(h.Manager != nil, h.Trace != nil)
	}

	ctx.SetContentType("text/event-stream")
	ctx.Response.Header.Set("Cache-Control", "no-cache, no-store, must-revalidate")
	ctx.Response.Header.Set("Connection", "keep-alive")
	ctx.Response.Header.Set("X-Accel-Buffering", "no") // disable nginx buffering
	setCORSHeaders(ctx)

	ctx.SetBodyStreamWriter(func(w *bufio.Writer) {
		h.streamLoop(w, channels)
	})

	return true
}

var validChannels = map[string]bool{
	"metrics": true, "events": true, "connections": true, "bandwidth": true,
	"status": true, "trace": true, "stats": true, "enforcement": true,
}

func parseChannels(raw string) map[string]bool {
	if raw == "" {
		return nil
	}
	out := make(map[string]bool)
	for _, ch := range strings.Split(raw, ",") {
		ch = strings.TrimSpace(strings.ToLower(ch))
		if validChannels[ch] {
			out[ch] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func allChannels(hasEBPF, hasTrace bool) map[string]bool {
	out := make(map[string]bool)
	if hasEBPF {
		out["metrics"] = true
		out["events"] = true
		out["connections"] = true
		out["bandwidth"] = true
	}
	if hasTrace {
		out["trace"] = true
		out["stats"] = true
		out["enforcement"] = true
	}
	out["status"] = true // always available
	return out
}

func setCORSHeaders(ctx *fasthttp.RequestCtx) {
	ctx.Response.Header.Set("Access-Control-Allow-Origin", "*")
	ctx.Response.Header.Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	ctx.Response.Header.Set("Access-Control-Allow-Headers", "Cache-Control, Last-Event-ID")
}

// sseCursor is a connection's read position in a recent ring, the number of
// events the ring overwrote before the connection read them, and whether the
// first overwrite is logged.
type sseCursor struct {
	pos, skipped uint64
	warned       bool
}

// advance moves the cursor to next and counts the events the named ring
// overwrote. The first overwrite of a connection is logged at once, so a tab
// left open through a flood shows in the log while it runs; streamLoop logs
// the total when the connection ends.
func (c *sseCursor) advance(ring string, next, skipped uint64) {
	c.pos, c.skipped = next, c.skipped+skipped
	if skipped > 0 && !c.warned {
		c.warned = true
		log.Printf("[ebpf] stream client fell behind: the %s ring overwrote %d events before it read them", ring, skipped)
	}
}

func (h *SSEHandler) streamLoop(w *bufio.Writer, channels map[string]bool) {
	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()

	var seq uint64
	var evCur, trCur sseCursor
	var enfCur uint64
	if channels["events"] && h.Manager != nil {
		evCur.pos = h.Manager.RecentEventsEnd()
	}
	if channels["trace"] && h.Trace != nil {
		trCur.pos = h.Trace.RecentTraceEnd()
	}
	defer func() {
		if evCur.skipped+trCur.skipped > 0 {
			log.Printf("[ebpf] stream client fell behind: %d firewall and %d trace events were overwritten before it read them", evCur.skipped, trCur.skipped)
		}
	}()

	h.sendInitialBurst(w, channels, &seq, &enfCur)
	if err := w.Flush(); err != nil {
		return
	}

	for range tick.C {
		seq++

		// Fast channels, every 1s.
		if channels["metrics"] && h.Manager != nil {
			h.sendMetrics(w, &seq)
		}
		if channels["events"] && h.Manager != nil {
			h.sendEvents(w, &seq, &evCur)
		}
		if channels["trace"] && h.Trace != nil {
			h.sendTrace(w, &seq, &trCur)
		}
		if channels["enforcement"] && h.Trace != nil {
			h.sendEnforcement(w, &seq, &enfCur)
		}

		// Medium channels, every 3s.
		if seq%3 == 0 {
			if channels["connections"] && h.Manager != nil {
				h.sendConnections(w, &seq)
			}
			if channels["bandwidth"] && h.Manager != nil {
				h.sendBandwidth(w, &seq)
			}
			if channels["stats"] && h.Trace != nil {
				h.sendStats(w, &seq)
			}
		}

		// Slow channels, every 5s.
		if seq%5 == 0 {
			if channels["status"] {
				h.sendStatus(w, &seq)
			}
		}

		// heartbeat comment (keep-alive)
		_, _ = fmt.Fprintf(w, ": hb %d\n\n", seq) // bufio errors are sticky; the flush reports a gone client

		if err := w.Flush(); err != nil {
			return // client disconnected
		}
	}
}

// sendInitialBurst pushes current snapshots for the subscribed channels
// immediately. The events and trace channels have none: they carry only what
// arrives after the connection opens. The enforcement channel starts with the
// log as it is, then carries what is new or changed in it.
func (h *SSEHandler) sendInitialBurst(w *bufio.Writer, channels map[string]bool, seq, enfCur *uint64) {
	if channels["status"] {
		h.sendStatus(w, seq)
	}
	if channels["metrics"] && h.Manager != nil {
		h.sendMetrics(w, seq)
	}
	if channels["connections"] && h.Manager != nil {
		h.sendConnections(w, seq)
	}
	if channels["bandwidth"] && h.Manager != nil {
		h.sendBandwidth(w, seq)
	}
	if channels["stats"] && h.Trace != nil {
		h.sendStats(w, seq)
	}
	if channels["enforcement"] && h.Trace != nil {
		h.sendEnforcement(w, seq, enfCur)
	}
}

func (h *SSEHandler) sendMetrics(w *bufio.Writer, seq *uint64) {
	m, err := h.Manager.ReadMetrics()
	if err != nil {
		return
	}
	writeSSE(w, "metrics", seq, m)
}

func (h *SSEHandler) sendEvents(w *bufio.Writer, seq *uint64, cur *sseCursor) {
	evts, next, skipped := h.Manager.RecentEventsSince(cur.pos, 200)
	cur.advance("firewall event", next, skipped)
	if len(evts) == 0 {
		return // skip empty frames
	}
	writeSSE(w, "events", seq, map[string]interface{}{
		"events": evts,
		"count":  len(evts),
	})
}

func (h *SSEHandler) sendConnections(w *bufio.Writer, seq *uint64) {
	conns, err := h.Manager.ListConnections(200)
	if err != nil {
		return
	}
	writeSSE(w, "connections", seq, map[string]interface{}{
		"connections": conns,
		"count":       len(conns),
	})
}

func (h *SSEHandler) sendBandwidth(w *bufio.Writer, seq *uint64) {
	bw, err := h.Manager.ListBandwidth(200)
	if err != nil {
		return
	}
	writeSSE(w, "bandwidth", seq, map[string]interface{}{
		"entries": bw,
		"count":   len(bw),
	})
}

func (h *SSEHandler) sendStatus(w *bufio.Writer, seq *uint64) {
	payload := make(map[string]interface{})
	if h.Manager != nil {
		payload["ebpf"] = h.Manager.Status()
	}
	if h.Trace != nil {
		payload["trace"] = h.Trace.Status()
	}
	writeSSE(w, "status", seq, payload)
}

func (h *SSEHandler) sendTrace(w *bufio.Writer, seq *uint64, cur *sseCursor) {
	evts, next, skipped := h.Trace.RecentTraceSince(cur.pos, 500)
	cur.advance("trace event", next, skipped)
	if len(evts) == 0 {
		return
	}
	writeSSE(w, "trace", seq, evts)
}

func (h *SSEHandler) sendStats(w *bufio.Writer, seq *uint64) {
	s, err := h.Trace.GetStats()
	if err != nil {
		return
	}
	writeSSE(w, "stats", seq, s)
}

func (h *SSEHandler) sendEnforcement(w *bufio.Writer, seq, cur *uint64) {
	entries, next := h.Trace.EnforcementLogSince(*cur, 500)
	*cur = next
	if len(entries) == 0 {
		return
	}
	writeSSE(w, "enforcement", seq, entries)
}

var jsonPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, 0, 4096)
	},
}

// writeSSE writes a single SSE event frame:
//
//	event: <type>
//	id: <seq>
//	data: <json>
//
// Increments *seq atomically.
func writeSSE(w *bufio.Writer, event string, seq *uint64, data interface{}) {
	*seq++

	buf := jsonPool.Get().([]byte)[:0]
	defer func() { jsonPool.Put(buf) }()

	var err error
	buf, err = json.Marshal(data)
	if err != nil {
		return
	}

	_, _ = fmt.Fprintf(w, "event: %s\nid: %d\ndata: ", event, *seq) // bufio errors are sticky; the flush reports a gone client
	_, _ = w.Write(buf)                                             // bufio errors are sticky; the flush reports a gone client
	_, _ = w.WriteString("\n\n")                                    // bufio errors are sticky; the flush reports a gone client
}
