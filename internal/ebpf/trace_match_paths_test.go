package ebpf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// evalOne runs one policy over evt and returns the action and the log note.
func evalOne(t *testing.T, p EnforcementPolicy, evt TraceEvent) (uint32, string) {
	t.Helper()
	pe := NewPolicyEngine()
	p.Enabled = true
	addPolicy(t, pe, p)
	action, _ := pe.Evaluate(evt)
	log := pe.GetEnforcementLog(1)
	if len(log) == 0 {
		return action, ""
	}
	return action, log[0].FailureReason
}

func TestRenameDestinationMatches(t *testing.T) {
	evt := TraceEvent{EventType: TraceRename, EventName: "rename", Filename: "/tmp/x", Args: "/etc/ld.so.preload"}
	kill := EnforcementPolicy{Name: "p", Action: "kill", MatchFilename: "ld.so.preload"}

	if action, note := evalOne(t, kill, evt); action != ActionAlert || note == "" {
		t.Errorf("kill policy on a destination: action=%d note=%q, want an alert that says why", action, note)
	}
	alert := kill
	alert.Action = "alert"
	if action, note := evalOne(t, alert, evt); action != ActionAlert || note != "" {
		t.Errorf("alert policy on a destination: action=%d note=%q", action, note)
	}
	away := evt
	away.Filename, away.Args = "/etc/ld.so.preload", "/tmp/x"
	if action, note := evalOne(t, kill, away); action != ActionKill || note != "" {
		t.Errorf("kill policy on the source: action=%d note=%q, want the kill", action, note)
	}
	away.Filename = "/etc/hosts"
	if action, _ := evalOne(t, kill, away); action != ActionMonitor {
		t.Errorf("neither path matches: action=%d", action)
	}
}

func TestUncertainPathAlertsOnly(t *testing.T) {
	kill := EnforcementPolicy{Name: "p", Action: "kill", EventTypes: []string{"openat"}, MatchFilename: "/etc/shadow"}
	open := TraceEvent{EventType: TraceOpen, EventName: "openat", PID: 77, Filename: "shadow", PathUnresolved: true}
	if action, _ := evalOne(t, kill, open); action != ActionAlert {
		t.Errorf("unresolved name: action=%d, want alert", action)
	}
	open.PathUnresolved = false
	if action, _ := evalOne(t, kill, open); action != ActionMonitor {
		t.Errorf("a resolved path is matched as it is: action=%d", action)
	}
	open.PathUnresolved, open.Filename = true, "hadow"
	if action, _ := evalOne(t, kill, open); action != ActionMonitor {
		t.Errorf("part of a name is no match: action=%d", action)
	}

	high := kill
	high.MinSeverity = "high"
	for _, name := range []string{"/proc/self/root/etc/shadow", "/proc/77/root/etc/shadow", "/proc/self/cwd/shadow", "/proc/thread-self/fd/3/shadow"} {
		open := TraceEvent{EventType: TraceOpen, EventName: "openat", PID: 77, Filename: name}
		if action, _ := evalOne(t, high, open); action != ActionAlert {
			t.Errorf("%s: action=%d, want alert", name, action)
		}
	}
	other := TraceEvent{EventType: TraceOpen, EventName: "openat", PID: 77, Filename: "/proc/78/root/etc/shadow", Severity: SevHigh}
	whole := high
	whole.MatchFilename = "/etc/sha"
	if got := otherPaths(&other, matchTerms(whole.MatchFilename)); len(got) != 0 {
		t.Errorf("another process's procfs link was rewritten: %v", got)
	}
}

func TestDotDotOverLinkIsUnresolved(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"real", "far/deep"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "far/deep"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	pid := uint32(os.Getpid())
	for name, want := range map[string]bool{"/real/../x": false, "/link/../x": true, "/link/x": false, "/missing/../x": true} {
		te := rawEvent(pid, TraceOpen, dir+name, "").ToTraceEvent(0)
		if te.PathUnresolved != want {
			t.Errorf("%s: unresolved=%t, want %t (%q)", name, te.PathUnresolved, want, te.Filename)
		}
	}
}

func TestRelativeChownIsUnresolved(t *testing.T) {
	fakeProcCWD(t, 4242, nil)
	te := rawEvent(4242, TraceChown, "shadow", "").ToTraceEvent(0)
	if !te.PathUnresolved || te.Filename != filepath.Join(fakeCWD, "shadow") {
		t.Fatalf("chown: unresolved=%t filename=%q", te.PathUnresolved, te.Filename)
	}
}

func TestUnreadArgumentAlertsOnly(t *testing.T) {
	te := (&RawTraceEvent{PID: 7, EventType: TraceUnlink, ProcFlags: traceEvtArgsUnreadable}).ToTraceEvent(0)
	if !te.ArgsUnreadable || !strings.Contains(te.Description, "[argument unreadable]") {
		t.Fatalf("unreadable=%t description=%q", te.ArgsUnreadable, te.Description)
	}
	kill := EnforcementPolicy{Name: "p", Action: "kill", EventTypes: []string{te.EventName}, MatchFilename: "/etc/shadow"}
	if action, note := evalOne(t, kill, te); action != ActionAlert || note == "" {
		t.Errorf("unread path: action=%d note=%q, want an alert that says why", action, note)
	}
	uid := uint32(5)
	kill.MatchUID = &uid
	if action, _ := evalOne(t, kill, te); action != ActionMonitor {
		t.Errorf("another condition fails: action=%d", action)
	}
	te.Comm = "wiper"
	plain := EnforcementPolicy{Name: "p", Action: "kill", EventTypes: []string{te.EventName}, MatchComm: "wiper"}
	if action, _ := evalOne(t, plain, te); action != ActionKill {
		t.Errorf("a policy with no path condition: action=%d, want the kill", action)
	}
	connect := (&RawTraceEvent{PID: 7, EventType: TraceConnect, ProcFlags: traceEvtArgsUnreadable}).ToTraceEvent(0)
	port := EnforcementPolicy{Name: "p", Action: "kill", EventTypes: []string{"connect"}, MatchDestPort: "4444", MinSeverity: "medium"}
	if action, _ := evalOne(t, port, connect); action != ActionAlert {
		t.Errorf("unread address: action=%d, want alert", action)
	}
	open := (&RawTraceEvent{PID: 7, EventType: TraceOpen, ProcFlags: traceEvtArgsUnreadable, Detail: atFDCWDDetail}).ToTraceEvent(0)
	open.Filename = "/tmp/x"
	if action, _ := evalOne(t, EnforcementPolicy{Name: "p", Action: "kill", MatchFilename: "/etc/shadow"}, open); action != ActionMonitor {
		t.Errorf("an open with unread flags has its path: action=%d", action)
	}
	for _, typ := range []uint32{TraceUnlink, TraceExecve} {
		read := (&RawTraceEvent{PID: 7, EventType: typ, ProcFlags: traceEvtArgsUnreadable}).ToTraceEvent(0)
		read.Filename = "/tmp/x"
		if action, _ := evalOne(t, EnforcementPolicy{Name: "p", Action: "kill", MatchFilename: "/etc/shadow"}, read); action != ActionMonitor {
			t.Errorf("%s has its path, only another argument is unread: action=%d", read.EventName, action)
		}
	}
}
