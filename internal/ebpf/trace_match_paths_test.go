package ebpf

import (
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
	if NewPolicyEngine().matchOtherPath(&whole, other) {
		t.Error("another process's procfs link was rewritten")
	}
}

// A ".." may step back over a symlink. The cleaned path is matched as it is,
// and the last component of the path written alerts wherever it may be.
func TestDotDotAlsoAlertsOnTheName(t *testing.T) {
	kill := EnforcementPolicy{Name: "p", Action: "kill", EventTypes: []string{"openat"}, MatchFilename: "/etc/shadow"}
	te := rawEvent(77, TraceOpen, "/tmp/d/../shadow", "").ToTraceEvent(0)
	if te.PathUnresolved || te.Filename != "/tmp/shadow" {
		t.Fatalf("unresolved=%t filename=%q", te.PathUnresolved, te.Filename)
	}
	if action, note := evalOne(t, kill, te); action != ActionAlert || note == "" {
		t.Errorf("another directory: action=%d note=%q, want an alert that says why", action, note)
	}
	kill.MatchFilename = "/tmp/shadow"
	if action, note := evalOne(t, kill, te); action != ActionKill || note != "" {
		t.Errorf("the cleaned path: action=%d note=%q, want the kill", action, note)
	}
	kill.MatchFilename = "/etc/shadow"
	if action, _ := evalOne(t, kill, rawEvent(77, TraceOpen, "/tmp/d/shadow", "").ToTraceEvent(0)); action != ActionMonitor {
		t.Errorf("no \"..\": action=%d", action)
	}
	ran := EnforcementPolicy{Name: "p", Action: "alert", EventTypes: []string{"execve"}, MatchFilename: "/tmp/ls"}
	if action, _ := evalOne(t, ran, rawEvent(77, TraceExecve, "/usr/bin/ls", "ls\x00/srv/../x").ToTraceEvent(0)); action != ActionMonitor {
		t.Errorf("\"..\" in an argument: action=%d", action)
	}
}

// A match that was not held back wins over one that was, whatever the IDs.
func TestHeldMatchLosesTheTie(t *testing.T) {
	pe := NewPolicyEngine()
	held := addPolicy(t, pe, EnforcementPolicy{Name: "k", Enabled: true, Action: "kill", MatchFilename: "/srv/evil/"})
	plain := addPolicy(t, pe, EnforcementPolicy{Name: "a", Enabled: true, Action: "alert", MatchFilename: "/srv/evil/x"})
	if held.ID >= plain.ID {
		t.Fatal("the held policy must have the lower ID")
	}
	evt := TraceEvent{EventType: TraceRename, EventName: "rename", Filename: "/var/x", Args: "/srv/evil/x"}
	for range 50 {
		if action, id := pe.Evaluate(evt); action != ActionAlert || id != plain.ID {
			t.Fatalf("action=%d policy %d won, want the alert of policy %d", action, id, plain.ID)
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

// A relative exec path stays as written. Where the process runs the file at
// that path in its directory, the joined path is matched as well, for an alert
// only: the directory is read after the fact.
func TestRelativeExecAlertsOnItsDirectory(t *testing.T) {
	fakeProcCWD(t, 4242, nil)
	image := filepath.Join(fakeCWD, "payload")
	prev := procExeFn
	procExeFn = func(uint32) (string, error) { return image, nil }
	t.Cleanup(func() { procExeFn = prev })
	event := func() TraceEvent { return rawEvent(4242, TraceExecve, "./payload", "").ToTraceEvent(0) }
	kill := func(term string) EnforcementPolicy {
		return EnforcementPolicy{Name: "p", Action: "kill", EventTypes: []string{"execve"}, MatchFilename: term}
	}

	te := event()
	if te.Filename != "./payload" || te.Cwd != fakeCWD || te.PathUnresolved {
		t.Fatalf("filename=%q cwd=%q unresolved=%t", te.Filename, te.Cwd, te.PathUnresolved)
	}
	if action, note := evalOne(t, kill(fakeCWD+"/"), te); action != ActionAlert || note == "" {
		t.Errorf("kill policy on the directory: action=%d note=%q, want an alert that says why", action, note)
	}
	if action, note := evalOne(t, kill("./payload"), te); action != ActionKill || note != "" {
		t.Errorf("kill policy on the path as written: action=%d note=%q, want the kill", action, note)
	}
	if got := correlationEventOf(&te).Filename; got != "./payload" {
		t.Errorf("the kill chains see %q, want the path as written", got)
	}

	// The exec is not done yet, or the file is a script its interpreter reads.
	image = "/usr/bin/bash"
	te = event()
	if te.Cwd != "" {
		t.Fatalf("cwd=%q for a file that is not the image", te.Cwd)
	}
	if action, _ := evalOne(t, kill(fakeCWD+"/"), te); action != ActionMonitor {
		t.Errorf("directory term without a confirmed directory: action=%d", action)
	}
	if action, _ := evalOne(t, kill("/usr/local/bin/payload"), te); action != ActionAlert {
		t.Errorf("file term without a confirmed directory: action=%d, want alert", action)
	}
}
