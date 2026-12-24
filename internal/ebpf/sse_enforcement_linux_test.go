package ebpf

import (
	"bufio"
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A stream client gets the log once, then only what is added or changed, whether
// the control plane has taken it or not.
func TestStreamSendsEachEnforcementEntryOnce(t *testing.T) {
	tm := NewTraceManager(TraceManagerConfig{}, nil)
	pe := tm.policyEngine
	add := func(file string) {
		pe.mu.Lock()
		defer pe.mu.Unlock()
		pe.appendLogLocked(EnforcementLogEntry{PolicyID: 1, Action: "alert", Event: TraceEvent{PID: 7, Filename: file}})
	}
	h := &SSEHandler{Trace: tm}
	var cur, seq uint64
	tick := func() string {
		var b bytes.Buffer
		w := bufio.NewWriter(&b)
		h.sendEnforcement(w, &seq, &cur)
		_ = w.Flush()
		return b.String()
	}
	add("/etc/first")
	if got := tick(); strings.Count(got, "/etc/first") != 1 {
		t.Fatalf("a new client got %q", got)
	}
	for range 3 {
		if got := tick(); got != "" {
			t.Fatalf("sent again: %q", got)
		}
		tm.DrainEnforcementLog(0)
	}
	add("/etc/second")
	tm.DrainEnforcementLog(0)
	if got := tick(); strings.Contains(got, "/etc/first") || strings.Count(got, "/etc/second") != 1 {
		t.Fatalf("after one new entry: %q", got)
	}
	// An outcome that arrives after the entry was sent to the client.
	evt := TraceEvent{PID: 9, TimestampNs: 5, Filename: "/etc/third"}
	pe.mu.Lock()
	pe.appendLogLocked(EnforcementLogEntry{PolicyID: 2, Action: "kill", Event: evt})
	pe.mu.Unlock()
	tick()
	pe.RecordSignalOutcome(2, evt, errors.New("refused here"))
	if got := tick(); strings.Count(got, "refused here") != 1 {
		t.Fatalf("after the outcome: %q", got)
	}
	if got := tick(); got != "" {
		t.Fatalf("sent again: %q", got)
	}
}

// More new entries than one frame holds follow in the next ones, none twice.
func TestEnforcementCursorOverMoreThanOneFrame(t *testing.T) {
	pe := NewPolicyEngine()
	add := func(pid uint32) {
		pe.mu.Lock()
		defer pe.mu.Unlock()
		pe.appendLogLocked(EnforcementLogEntry{Action: "alert", Event: TraceEvent{PID: pid}})
	}
	add(1)
	_, cur := pe.EnforcementLogSince(0, 2)
	for pid := uint32(2); pid <= 6; pid++ {
		add(pid)
	}
	pe.DrainEnforcementLog(3)
	var got []uint32
	for range 4 {
		var frame []EnforcementLogEntry
		frame, cur = pe.EnforcementLogSince(cur, 2)
		for _, e := range slices.Backward(frame) {
			got = append(got, e.Event.PID)
		}
	}
	if !slices.Equal(got, []uint32{2, 3, 4, 5, 6}) {
		t.Fatalf("read %v", got)
	}
}
