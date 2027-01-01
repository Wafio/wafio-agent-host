package agent

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	gojson "github.com/goccy/go-json"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// sentEvent is e as the drain sends it with this program.
func sentEvent(t *testing.T, e wafebpf.TraceEvent, program *wafebpf.Program) []byte {
	t.Helper()
	p := &PushPayload{}
	if !p.addQueuedTrace(&wafebpf.QueuedTraceEvent{Event: e, Program: program}, nil) || len(p.TraceEvents) != 1 {
		t.Fatal("event not sent")
	}
	return p.TraceEvents[0]
}

// ingested is an event as a control plane of this module's version reads it,
// without the two program fields.
func ingested(t *testing.T, event []byte) map[string]any {
	t.Helper()
	var payload tracefilter.TraceEventPayload
	if err := gojson.Unmarshal(event, &payload); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "exe_path")
	delete(fields, "exe_on_host")
	return fields
}

func TestTraceEventSentWithItsProgram(t *testing.T) {
	_, kept := admitTestEvents()
	event := kept[1]
	plain := forwardEvent(t, event)
	for _, c := range []struct {
		name    string
		program *wafebpf.Program
		added   string
	}{
		{"on the host", wafebpf.KnownProgram("/usr/bin/curl", true), `,"exe_path":"/usr/bin/curl","exe_on_host":true}`},
		{"elsewhere", wafebpf.KnownProgram("/usr/bin/curl", false), `,"exe_path":"/usr/bin/curl"}`},
		{"not found", wafebpf.KnownProgram("", false), `}`},
		{"still being checked", &wafebpf.Program{}, `}`},
		{"none", nil, `}`},
	} {
		got := sentEvent(t, event, c.program)
		if want := strings.TrimSuffix(string(plain), "}") + c.added; string(got) != want {
			t.Errorf("%s: sent %s, want %s", c.name, got, want)
		}
		if !reflect.DeepEqual(ingested(t, got), ingested(t, plain)) {
			t.Errorf("%s: a control plane reads another event from %s", c.name, got)
		}
	}
}

// The forwarding filter decides an event with a program as it decides it
// without, and the hook leaves one whose program is being checked to the drain.
func TestTraceForwardingWithAProgram(t *testing.T) {
	msg, _ := forwardTestFilter(t)
	f := newTraceForwardFilter()
	defer f.close()
	f.handle(msg)
	admit := (&PushClient{}).admitTrace(f)
	program := wafebpf.KnownProgram("/opt/app/bin/app", true)
	held, kept := admitTestEvents()
	for _, e := range append(held, kept...) {
		drop := f.drop(forwardEvent(t, e))
		if got := f.drop(sentEvent(t, e, program)); got != drop {
			t.Errorf("%s %s: dropped %v with a program, %v without", e.EventName, e.Comm, got, drop)
		}
		if b, hold := admit(e, program); hold != drop || !hold && !bytes.Equal(b, sentEvent(t, e, program)) {
			t.Errorf("%s %s: admit held %v and encoded %s", e.EventName, e.Comm, hold, b)
		}
		if b, hold := admit(e, &wafebpf.Program{}); b != nil || hold {
			t.Errorf("%s %s: decided before its program was known", e.EventName, e.Comm)
		}
	}
}

// TestTraceProgramBytes reports what exe_path and exe_on_host add to a batch.
func TestTraceProgramBytes(t *testing.T) {
	programs := []string{"/usr/bin/bash", "/usr/sbin/nginx", "/usr/sbin/sshd", "/usr/lib/systemd/systemd",
		"/usr/bin/python3.12", "/opt/app/releases/2026-12-01/bin/server", "/usr/bin/curl", "/usr/sbin/php-fpm8.3"}
	const events = 500
	var plain, with []byte
	for i := range events {
		e := wafebpf.TraceEvent{
			EventID:   fmt.Sprintf("5f2c9a1b7d3e4c10:%d:%d:2", 81234567000000+i*137911, 4000+i%64),
			Timestamp: "2026-12-25T05:00:00.123456789Z", TimestampNs: 1798002000123456789 + int64(i)*1000003,
			ProcessStartNs: 81230000000000 + uint64(i%64)*31, CgroupID: 4711 + uint64(i%5),
			PID: 4000 + uint32(i%64), TID: 4000 + uint32(i%64), PPID: 800 + uint32(i%9), UID: uint32(i % 3 * 33), GID: uint32(i % 3 * 33),
			EventType: 2, EventName: "openat", Category: "file", Severity: 1, SeverityName: "low",
			Comm: "worker", ParentComm: "systemd", Filename: fmt.Sprintf("/var/lib/app/data/%x/item-%d.json", i*2654435761%997, i),
			Description: "file opened", ActionName: "monitor",
		}
		plain = append(plain, sentEvent(t, e, nil)...)
		with = append(with, sentEvent(t, e, wafebpf.KnownProgram(programs[(i*7)%len(programs)], true))...)
	}
	zipped := func(b []byte) int {
		var out bytes.Buffer
		z := gzip.NewWriter(&out)
		if _, err := z.Write(b); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Len()
	}
	t.Logf("%d events: %d bytes without the program, %d with it (+%.1f per event); gzip %d and %d (+%.1f per event)",
		events, len(plain), len(with), float64(len(with)-len(plain))/events,
		zipped(plain), zipped(with), float64(zipped(with)-zipped(plain))/events)
}
