//go:build linux

package ebpf

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttputil"
)

const apiToken = "golden-token"

var apiTime = time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)

// apiStates names the host states a request can meet.
var apiStates = map[string]string{
	"absent":  "no firewall manager; the tracer holds three events, one policy and one enforcement entry",
	"stopped": "the dataplane is not running",
	"running": "the dataplane runs with no BPF map loaded, fixed metrics and two firewall events",
	"allow":   "running, with geo allow mode in force",
}

func apiFirewallEvents() []Event {
	return []Event{
		{Timestamp: apiTime, SrcIP: "192.0.2.1", DstIP: "198.51.100.1", SrcPort: 40000, DstPort: 22, Proto: "TCP", Action: "drop", Reason: "blocklist", PktLen: 60},
		{Timestamp: apiTime, SrcIP: "192.0.2.2", DstIP: "198.51.100.1", DstPort: 443, Proto: "UDP", Action: "drop", Reason: "geoblock", PktLen: 90, GeoMode: "block"},
	}
}

func apiTraceEvents() []TraceEvent {
	event := func(eventType uint32, name, category, comm string, severity uint32) TraceEvent {
		return TraceEvent{ActivityOutcome: "attempted", Timestamp: "2025-01-02T03:04:05Z", TimestampNs: apiTime.UnixNano(),
			PID: 100 + eventType, EventType: eventType, EventName: name, Category: category, Comm: comm,
			Severity: severity, SeverityName: severityName(severity), ActionName: "monitor"}
	}
	return []TraceEvent{
		event(TraceExecve, "execve", "process", "sh", SevHigh),
		event(TraceOpen, "openat", "file", "cat", SevInfo),
		event(TraceConnect, "connect", "network", "curl", SevMedium),
	}
}

func apiTracer(t *testing.T) *TraceManager {
	t.Helper()
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	policy := EnforcementPolicy{ID: 1, Name: "no shells", Enabled: true, EventTypes: []string{"execve"}, MatchComm: "sh", Action: "alert"}
	if err := tm.ReplacePolicies([]EnforcementPolicy{policy}); err != nil {
		t.Fatal(err)
	}
	for _, e := range apiTraceEvents() {
		tm.RecordEvent(e)
	}
	tm.policyEngine.Evaluate(apiTraceEvents()[0])
	return tm
}

func apiManager(state string) *Manager {
	if state == "absent" {
		return nil
	}
	m := NewManager(ManagerConfig{}, log.New(io.Discard, "", 0))
	if state == "stopped" {
		return m
	}
	m.running, m.startedAt, m.ifName, m.ifIndex = true, apiTime, "eth0", 2
	m.lastMetrics = &Metrics{RxPackets: 10, RxBytes: 1000, DroppedPackets: 2, PPS: 1.5, BPS: 150, DropRate: 20, Timestamp: apiTime}
	for _, e := range apiFirewallEvents() {
		m.recentEvents.push(e)
	}
	if state == "allow" {
		m.geoState = GeoRangeState{Mode: GeoModeAllow, Countries: []string{"ID"}}
	}
	return m
}

// apiServer serves the routes of one state with the host agent's server
// settings and returns a client for it.
func apiServer(t *testing.T, m *Manager, tm *TraceManager) *http.Client {
	t.Helper()
	sse := &SSEHandler{Manager: m, Trace: tm, AuthToken: apiToken}
	trace := &TraceFastHTTPHandler{Trace: tm, AuthToken: apiToken}
	firewall := &FastHTTPHandler{Manager: m, AuthToken: apiToken}
	server := &fasthttp.Server{Name: "wafio-agent", NoDefaultContentType: true, DisablePreParseMultipartForm: true,
		Handler: func(ctx *fasthttp.RequestCtx) {
			if !sse.Handle(ctx) && !trace.Handle(ctx) && !firewall.Handle(ctx) {
				ctx.SetStatusCode(fasthttp.StatusNotFound)
			}
		}}
	ln := fasthttputil.NewInmemoryListener()
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = ln.Close() })
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableCompression: true,
		DialContext:        func(context.Context, string, string) (net.Conn, error) { return ln.Dial() },
	}}
}

type apiRequest struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	// Authorization is the whole header; "" sends none.
	Authorization string `json:"authorization,omitempty"`
	Body          string `json:"body,omitempty"`
}

type apiResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    any               `json:"body"`
}

var (
	apiKernel  = regexp.MustCompile(`"kernel_version":"[^"]*"`)
	apiUptime  = regexp.MustCompile(`"uptime_seconds":[0-9.e+]+`)
	apiStamp   = regexp.MustCompile(`"timestamp":"[^"]*"`)
	apiDecoder = regexp.MustCompile(`(body: )(json: |invalid character |unexpected end )(\\.|[^"\\])*`)
)

// apiNormalise hides what depends on the host, the clock or the JSON decoder.
func apiNormalise(body string) string {
	body = apiKernel.ReplaceAllString(body, `"kernel_version":"<kernel>"`)
	body = apiUptime.ReplaceAllString(body, `"uptime_seconds":"<uptime>"`)
	body = apiDecoder.ReplaceAllString(body, `$1<decode error>`)
	return apiStamp.ReplaceAllStringFunc(body, func(s string) string {
		if strings.Contains(s, "2025-01-02T03:04:05Z") {
			return s
		}
		return `"timestamp":"<now>"`
	})
}

func apiHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for name, values := range h {
		if name != "Date" && name != "Content-Length" {
			out[strings.ToLower(name)] = strings.Join(values, ", ")
		}
	}
	return out
}

func apiDo(t *testing.T, client *http.Client, in apiRequest) apiResponse {
	t.Helper()
	req, err := http.NewRequest(in.Method, "http://agent"+in.Path, strings.NewReader(in.Body))
	if err != nil {
		t.Fatal(err)
	}
	if in.Authorization != "" {
		req.Header.Set("Authorization", in.Authorization)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := apiResponse{Status: res.StatusCode, Headers: apiHeaders(res.Header), Body: apiNormalise(string(raw))}
	if res.Header.Get("Content-Type") == "application/json" && json.Valid(raw) {
		out.Body = json.RawMessage(out.Body.(string))
	}
	return out
}
