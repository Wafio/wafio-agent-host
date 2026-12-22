//go:build linux

package ebpf

import (
	"bufio"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type streamInput struct {
	State    string `json:"state"`
	Channels string `json:"channels"`
	// Frames is how many frames are read before the next step.
	Frames int `json:"frames_at_connect"`
	// LaterEvents records the state's events again after those frames, and
	// reads up to the first heartbeat.
	LaterEvents bool `json:"events_then_heartbeat,omitempty"`
}

type streamResult struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Frames  []string          `json:"frames"`
}

// readFrame reads one SSE frame, its closing blank line included.
func readFrame(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	var frame strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("stream ended: %v", err)
		}
		frame.WriteString(line)
		if line == "\n" {
			return apiNormalise(frame.String())
		}
	}
}

func readStream(t *testing.T, in streamInput) streamResult {
	t.Helper()
	m, tm := apiManager(in.State), apiTracer(t)
	path := "/api/ebpf/stream"
	if in.Channels != "" {
		path += "?channels=" + in.Channels
	}
	req, err := http.NewRequest("GET", "http://agent"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", apiBearer)
	res, err := apiServer(t, m, tm).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out := streamResult{Status: res.StatusCode, Headers: apiHeaders(res.Header)}
	body := bufio.NewReader(res.Body)
	for range in.Frames {
		out.Frames = append(out.Frames, readFrame(t, body))
	}
	if !in.LaterEvents {
		return out
	}
	m.recentEventsMu.Lock()
	m.recentEvents.push(apiFirewallEvents()[0])
	m.recentEventsMu.Unlock()
	tm.RecordEvent(apiTraceEvents()[1])
	for {
		frame := readFrame(t, body)
		out.Frames = append(out.Frames, frame)
		if strings.HasPrefix(frame, ": hb ") {
			return out
		}
	}
}

func TestGoldenAPIStream(t *testing.T) {
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   streamInput
	}{
		{"every channel by default, snapshots first", streamInput{State: "running", Frames: 4}},
		{"unknown channels fall back to every channel", streamInput{State: "running", Channels: "nope", Frames: 4}},
		{"chosen channels only", streamInput{State: "running", Channels: "Metrics,enforcement", Frames: 2}},
		{"without a firewall manager", streamInput{State: "absent", Frames: 3}},
		{"events after the connection and the heartbeat", streamInput{State: "running", Channels: "status,events,trace", Frames: 1, LaterEvents: true}},
	} {
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: readStream(t, c.in)})
	}
	golden.Check(t, "local-api", "stream", cases)
}

func TestGoldenAPIStreamMethods(t *testing.T) {
	runAPICases(t, "stream_methods", []struct {
		name string
		in   apiSequence
	}{
		{"preflight", apiSequence{"running", []apiRequest{apiSend("OPTIONS", "/api/ebpf/stream", ``)}}},
		{"preflight needs the token", apiSequence{"running", []apiRequest{{Method: "OPTIONS", Path: "/api/ebpf/stream"}}}},
		{"another method", apiSequence{"running", []apiRequest{apiSend("POST", "/api/ebpf/stream", ``)}}},
		{"no token", apiSequence{"running", []apiRequest{{Method: "GET", Path: "/api/ebpf/stream"}}}},
	})
}

func TestGoldenAPIStreamChannels(t *testing.T) {
	sorted := func(m map[string]bool) []string { return slices.Sorted(maps.Keys(m)) }
	var cases []golden.Case
	for _, raw := range []string{"", "metrics", " Trace , stats ", "nope", "nope,bandwidth", "events,events", ","} {
		cases = append(cases, golden.Case{Name: "channels " + raw, Input: raw, Expected: sorted(parseChannels(raw))})
	}
	type has struct {
		Firewall bool `json:"firewall"`
		Trace    bool `json:"trace"`
	}
	for _, in := range []has{{true, true}, {true, false}, {false, true}, {false, false}} {
		cases = append(cases, golden.Case{Name: "default channels", Input: in, Expected: sorted(allChannels(in.Firewall, in.Trace))})
	}
	golden.Check(t, "local-api", "stream_channels", cases)
}
