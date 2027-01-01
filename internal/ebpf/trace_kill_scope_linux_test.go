//go:build linux

package ebpf

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// ringRecord is a record as the kernel writes it, with the fields the kill scope
// reads.
func ringRecord(eventType, severity, procFlags, aux uint32, filename string) []byte {
	b := make([]byte, TraceEventSizeWithIdentity)
	binary.LittleEndian.PutUint32(b[16:], 4242)
	binary.LittleEndian.PutUint32(b[36:], eventType)
	binary.LittleEndian.PutUint32(b[40:], severity)
	copy(b[traceFilenameOff:traceFilenameOff+255], filename)
	binary.LittleEndian.PutUint32(b[TraceEventSize:], procFlags)
	binary.LittleEndian.PutUint32(b[TraceEventSize+4:], aux)
	return b
}

// openRecord is the record of an open that reached file: by path, below the directory /dir
// when there is one.
func openRecord(path, dir, file string) []byte {
	marks := traceEvtFile
	if dir != "" {
		marks |= traceEvtDir
	}
	b := ringRecord(TraceOpen, SevInfo, marks, 0, path)
	copy(b[traceArgsOff:], dir)
	return append(append(b, file...), 0)
}

// A stored policy of any action keeps to what it matched when it was written: a call
// its event type did not stand for leaves no trace in it, and a path that reads
// differently now matches as it read then. One with full coverage matches them all.
func TestStoredPoliciesKeepTheirScope(t *testing.T) {
	fakeProcCWD(t, 4242, nil)
	fakeProcFD(t, 4242, 5, "/etc")
	long := "/tmp/" + strings.Repeat("d/", 150) + "shadow"
	longRecord := ringRecord(TraceUnlink, SevLow, traceEvtPathCut, 0, long)
	binary.LittleEndian.PutUint32(longRecord[352+traceTailOff:], uint32(len(long)))
	copy(longRecord[352+traceTailOff+8:], long[len(long)-255:])
	const late = traceEvtPathLate

	for _, tc := range []struct {
		name    string
		event   string
		file    string
		record  []byte
		matches bool
	}{
		{"setuid", "setuid", "", ringRecord(TraceSetuid, SevCritical, 0, 0, ""), true},
		{"setresuid", "setuid", "", ringRecord(TraceSetuid, SevCritical, 2<<traceEvtCallShift, 0, ""), false},
		{"pkey_mprotect for a policy on every event", "", "", ringRecord(TraceMprotect, SevLow, 7<<traceEvtCallShift, 0, ""), false},
		{"chown below a descriptor", "chown", "/etc/", ringRecord(TraceChown, SevHigh, traceEvtDirfds, 5, "passwd"), false},
		{"chown matched by its name", "chown", "passwd", ringRecord(TraceChown, SevHigh, traceEvtDirfds, 5, "passwd"), true},
		{"chown of an absolute path", "chown", "/etc/", ringRecord(TraceChown, SevHigh, traceEvtDirfds, atFDCWDDetail, "/etc/passwd"), true},
		{"end of a long path", "unlink", "shadow", longRecord, false},
		{"start of a long path", "unlink", "/tmp/d/", longRecord, true},
		{"path read at exit", "unlink", "/etc/", ringRecord(TraceUnlink, SevLow, late, 0, "/etc/x"), false},
		{"any path read at exit", "unlink", "", ringRecord(TraceUnlink, SevLow, late, 0, "/etc/x"), true},
		{"open whose path was read at exit", "openat", "/etc/", ringRecord(TraceOpen, SevLow, late, 0, "/etc/x"), true},
		{"file behind a link", "openat", "/etc/", openRecord("/tmp/link", "", "/etc/x"), false},
		{"link in a watched directory", "openat", "/etc/", openRecord("/etc/link", "", "/srv/x"), true},
	} {
		for i, action := range []string{"alert", "simulate", "kill", "alert", "simulate", "kill"} {
			full := i >= 3
			t.Run(fmt.Sprintf("%s, %s, full coverage %v", tc.name, action, full), func(t *testing.T) {
				tm := &TraceManager{policyEngine: NewPolicyEngine()}
				p := EnforcementPolicy{Name: tc.name, Enabled: true, Action: action, KillAcknowledged: true, MatchFilename: tc.file, MatchComm: "a"}
				if tc.event != "" {
					p.EventTypes = []string{tc.event}
				}
				if full {
					p.EnforcementCoverage = "full"
				}
				p = *addPolicy(t, tm.policyEngine, p)
				copy(tc.record[80:96], "a") // comm
				evt, err := decodeTraceRecord(tc.record, 0, "t")
				if err != nil {
					t.Fatal(err)
				}
				read := evt
				var got recordedEffects
				tm.applyStored(tc.record, &evt, got.effects())
				stored, err := tm.policyEngine.GetPolicy(p.ID)
				if err != nil {
					t.Fatal(err)
				}
				log := tm.policyEngine.GetEnforcementLog(10)
				if evt.Filename != read.Filename || evt.Description != read.Description {
					t.Errorf("the event changed: %q %q", evt.Filename, evt.Description)
				}
				if !tc.matches && !full {
					if evt.Action != ActionMonitor || evt.PolicyID != 0 || len(got.kills)+len(got.logs)+len(log) != 0 || stored.HitCount != 0 {
						t.Errorf("action %d, effects %+v, hits %d, log %+v", evt.Action, got, stored.HitCount, log)
					}
					return
				}
				if evt.Action != ParseActionName(action) || evt.PolicyID != p.ID || len(log) != 1 || log[0].Event.EventID != evt.EventID || (action == "kill") != (len(got.kills) == 1) {
					t.Errorf("action %d of policy %d, effects %+v, log %+v", evt.Action, evt.PolicyID, got, log)
				}
			})
		}
	}
}

// The event of a call that gives no right on the host is reported LOW. A policy or a
// kill chain judges the severity that the call has on the host, and an event that one
// of them acted on keeps it.
func TestNoHostRightIsReportedLow(t *testing.T) {
	const mark = traceEvtNoHostRight
	setuid := func(marks uint32) []byte {
		b := ringRecord(TraceSetuid, SevCritical, marks, 0, "")
		binary.LittleEndian.PutUint32(b[16:], 1<<30)           // no process has this PID
		binary.LittleEndian.PutUint64(b[TraceEventSize-8:], 1) // process_start_ns
		return b
	}
	chown := ringRecord(TraceChown, SevHigh, mark, atFDCWDDetail, "/etc/x")
	alerted := setuid(mark)
	binary.LittleEndian.PutUint32(alerted[1408:], ActionAlert) // by a kernel rule

	for _, tc := range []struct {
		name     string
		record   []byte
		event    string // of the policy, "" for any
		action   string // of the policy, "" for no policy
		min      string
		severity uint32
		want     uint32
	}{
		{name: "no policy", record: setuid(mark), severity: SevLow},
		{name: "a call on the host", record: setuid(0), severity: SevCritical},
		{name: "kernel rule", record: alerted, severity: SevCritical, want: ActionAlert},
		{name: "alert that names the severity", record: setuid(mark), action: "alert", min: "critical", severity: SevCritical, want: ActionAlert},
		{name: "simulate that names the severity", record: chown, action: "simulate", min: "high", severity: SevHigh, want: ActionSimulate},
		{name: "kill that names the severity", record: chown, action: "kill", min: "high", severity: SevHigh, want: ActionKill},
		{name: "policy on another event", record: setuid(mark), event: "chown", action: "alert", severity: SevLow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tm := &TraceManager{policyEngine: NewPolicyEngine()}
			if tc.action != "" {
				p := EnforcementPolicy{Name: "p", Enabled: true, Action: tc.action, KillAcknowledged: true, MinSeverity: tc.min}
				if tc.event != "" {
					p.EventTypes = []string{tc.event}
				}
				addPolicy(t, tm.policyEngine, p)
			}
			evt, err := decodeTraceRecord(tc.record, 0, "t")
			if err != nil {
				t.Fatal(err)
			}
			var got recordedEffects
			tm.applyStored(tc.record, &evt, got.effects())
			if evt.Severity != tc.severity || evt.SeverityName != severityName(tc.severity) || evt.Action != tc.want {
				t.Errorf("severity %d (%s), action %d; want %d and %d", evt.Severity, evt.SeverityName, evt.Action, tc.severity, tc.want)
			}
		})
	}

	// Both steps of the chain want a critical event.
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	step := tracefilter.CorrelationStage{Within: time.Minute, Conditions: []tracefilter.CorrelationCondition{
		cond("event_name", "eq", "setuid"), cond("severity", "eq", SevCritical),
	}}
	tm.SetCorrelationRules([]*tracefilter.CorrelationRule{{
		ID: "c", Name: "Chain", Entity: tracefilter.CorrelateByProcess, MaxSpan: time.Minute,
		Action: tracefilter.CorrelationActionKill, Stages: []tracefilter.CorrelationStage{step, step},
	}})
	(*tm.correlation.Load())[0].chains[0].since = 0 // the records carry no time
	for i, want := range []struct{ severity, action uint32 }{{SevLow, ActionMonitor}, {SevCritical, ActionKill}} {
		record := setuid(mark)
		evt, err := decodeTraceRecord(record, 0, "t")
		if err != nil {
			t.Fatal(err)
		}
		var got recordedEffects
		tm.applyStored(record, &evt, got.effects())
		if evt.Severity != want.severity || evt.Action != want.action {
			t.Errorf("chain step %d: severity %d, action %d; want %v", i, evt.Severity, evt.Action, want)
		}
	}
}

// With full coverage a Kill policy kills for a call and a path that are certain, and
// only alerts for the rest. A policy that does not say how far it reaches, as an older
// control plane sends it, does neither.
func TestFullCoverageKillsForWhatIsCertain(t *testing.T) {
	fakeProcCWD(t, 4242, nil)
	prev := procExeFn
	procExeFn = func(uint32) (string, error) { return "/usr/bin/bash", nil }
	t.Cleanup(func() { procExeFn = prev })
	with := func(record []byte, off int, s string) []byte {
		copy(record[352+off:], s)
		return record
	}
	call := func(eventType, n uint32) []byte { return ringRecord(eventType, SevHigh, n<<traceEvtCallShift, 0, "") }
	link := func(n, marks uint32, old, name string) []byte {
		return with(ringRecord(TraceRename, SevHigh, n<<traceEvtCallShift|marks, atFDCWDDetail, old), 0, name)
	}
	exec := func(dir, name string) []byte {
		return with(with(ringRecord(TraceExecve, SevInfo, traceEvtDir, 0, name), 0, "-v"), traceDirRename*traceDirName, dir)
	}
	seen := ringRecord(TraceOpen, SevInfo, 23<<traceEvtCallShift, 0, "/etc/ssl/certs/x")
	for _, tc := range []struct {
		name, event, file string
		record            []byte
		want              uint32
	}{
		{"file behind a link", "openat", "/etc/ssl/", openRecord("/usr/lib/ssl/certs/x", "", "/etc/ssl/certs/x"), ActionKill},
		{"file behind a relative link", "openat", "/etc/ssl/", openRecord("link", "work", "/etc/ssl/certs/x"), ActionKill},
		{"file behind a path with ..", "openat", "/etc/ssl/", openRecord("/tmp/d/../x", "", "/etc/ssl/certs/x"), ActionKill},
		{"file behind a path that was not read", "openat", "/etc/ssl/", openRecord("", "", "/etc/ssl/certs/x"), ActionKill},
		{"another file behind a link", "openat", "/etc/ssl/", openRecord("/tmp/link", "", "/srv/x"), ActionMonitor},
		{"open seen by its file alone", "openat", "/etc/ssl/", seen, ActionKill},
		{"file without a path", "openat", "/etc/ssl/", ringRecord(TraceOpen, SevInfo, 23<<traceEvtCallShift|traceEvtNameless, 0, ""), ActionAlert},
		{"file without a path behind a descriptor", "openat", "/etc/ssl/", ringRecord(TraceOpen, SevInfo, traceEvtFile|traceEvtNameless, 0, "/proc/self/fd/9"), ActionAlert},
		{"file without a path for any open", "openat", "", ringRecord(TraceOpen, SevInfo, 23<<traceEvtCallShift|traceEvtNameless, 0, ""), ActionKill},
		{"open that no call asked for", "openat", "/etc/ssl/", ringRecord(TraceOpen, SevInfo, traceCallUnasked<<traceEvtCallShift, 0, "/etc/ssl/certs/x"), ActionAlert},
		{"setresuid", "setuid", "", call(TraceSetuid, 2), ActionKill},
		{"pkey_mprotect", "mprotect", "", call(TraceMprotect, 7), ActionKill},
		{"tgkill", "kill", "", call(TraceKill, 13), ActionKill},
		{"connection without connect()", "connect", "", call(TraceConnect, 24), ActionKill},
		{"32-bit unlink", "unlink", "/etc/", ringRecord(TraceUnlink, SevLow, 25<<traceEvtCallShift, 0, "/etc/x"), ActionKill},
		{"mmap", "mprotect", "", call(TraceMprotect, traceCallMmap), ActionAlert},
		{"dup2", "dup3", "", call(TraceDup, traceCallDup2), ActionAlert},
		{"tkill", "kill", "", call(TraceKill, traceCallTkill), ActionAlert},
		{"32-bit call", "prctl", "", call(TracePrctl, traceCallABI32), ActionAlert},
		{"rename onto a watched path", "rename", "/etc/", link(0, 0, "/tmp/x", "/etc/passwd"), ActionKill},
		{"cut name of a rename", "rename", "/etc/", link(0, traceEvtArgsCut, "/tmp/x", "/etc/passwd"), ActionAlert},
		{"link of a watched file", "rename", "/etc/", link(traceCallLink, 0, "/etc/passwd", "/tmp/x"), ActionKill},
		{"link in a watched directory", "rename", "/etc/", link(traceCallLink, 0, "/tmp/x", "/etc/passwd"), ActionKill},
		{"link written with ..", "rename", "/etc/", link(traceCallLink, 0, "/tmp/x", "/tmp/d/../../etc/passwd"), ActionAlert},
		{"symlink in a watched directory", "rename", "/etc/", link(traceCallSymlink, 0, "/tmp/x", "/etc/x"), ActionKill},
		{"symlink to a watched file", "rename", "/etc/", link(traceCallSymlink, 0, "/etc/passwd", "/tmp/x"), ActionAlert},
		{"program in the recorded directory", "execve", "/srv/evil/", exec("evil", "./run"), ActionMonitor},
		{"program in a recorded directory of one name", "execve", "/evil/", exec("evil", "./run"), ActionKill},
		{"program above the recorded directory", "execve", "/evil/", exec("evil", "a/../run"), ActionAlert},
		{"program of that name elsewhere", "execve", "/usr/bin/run", exec("evil", "./run"), ActionMonitor},
	} {
		for _, coverage := range []string{"full", "", "standard", "later"} {
			tm := &TraceManager{policyEngine: NewPolicyEngine()}
			addPolicy(t, tm.policyEngine, EnforcementPolicy{Name: tc.name, Enabled: true, Action: "kill", KillAcknowledged: true,
				EventTypes: []string{tc.event}, MatchFilename: tc.file, EnforcementCoverage: coverage})
			evt, err := decodeTraceRecord(tc.record, 0, "t")
			if err != nil {
				t.Fatal(err)
			}
			var got recordedEffects
			tm.applyStored(tc.record, &evt, got.effects())
			want := uint32(ActionMonitor)
			if coverage == "full" {
				want = tc.want
			}
			if evt.Action != want || len(got.kills) == 1 != (want == ActionKill) {
				t.Errorf("%s, coverage %q: action %d, want %d (%s)", tc.name, coverage, evt.Action, want, evt.Description)
			}
			if evt.EventName == "execve" && (evt.Args != "-v" || evt.Cwd != "/evil") {
				t.Errorf("%s: args %q cwd %q", tc.name, evt.Args, evt.Cwd)
			}
		}
	}
}

// The log entry of a policy names the path the program used and the file behind it, the
// one of a Simulate policy too, and a file under its own path once.
func TestLogNamesTheFileOfAnOpen(t *testing.T) {
	name63 := strings.Repeat("d", 63)
	deep := "/etc/ssl/" + strings.Repeat(name63+"/", 4) + "x"
	for _, tc := range []struct{ path, dir, name, file, reached string }{
		{"/usr/lib/ssl/certs/x", "", "/usr/lib/ssl/certs/x", "/etc/ssl/certs/x", " [reached /etc/ssl/certs/x]"},
		{"link", "work", "/work/link", "/etc/ssl/certs/x", " [reached /etc/ssl/certs/x]"},
		{"/etc/ssl/certs/x", "", "/etc/ssl/certs/x", "", ""},
		{"/etc//ssl/certs/x", "", "/etc/ssl/certs/x", "/etc/ssl/certs/x", ""},
		{"x", strings.Repeat(name63+"\x00", 4) + "ssl" + strings.Repeat("\x00", 61) + "etc", deep, deep[:255], ""}, // the kernel keeps 255 bytes
	} {
		for _, action := range []string{"simulate", "alert", "kill"} {
			tm := &TraceManager{policyEngine: NewPolicyEngine()}
			addPolicy(t, tm.policyEngine, EnforcementPolicy{Name: "p", Enabled: true, Action: action, KillAcknowledged: true,
				EventTypes: []string{"openat"}, MatchFilename: "/etc/ssl/", EnforcementCoverage: "full"})
			record := openRecord(tc.path, tc.dir, tc.file)
			evt, err := decodeTraceRecord(record, 0, "t")
			if err != nil {
				t.Fatal(err)
			}
			var got recordedEffects
			tm.applyStored(record, &evt, got.effects())
			log := tm.policyEngine.GetEnforcementLog(1)
			if len(log) != 1 || log[0].Action != action {
				t.Fatalf("%s, %s: log %+v", tc.path, action, log)
			}
			if e := log[0].Event; e.Filename != tc.name || e.Description != "Opened "+tc.path+" (read)"+tc.reached {
				t.Errorf("%s, %s: file %q, description %q", tc.path, action, e.Filename, e.Description)
			}
		}
	}
}

// Late paths are armed only when every probe that finishes one is attached.
func TestLatePathReady(t *testing.T) {
	var all []string
	for _, p := range traceProbes {
		all = append(all, p.label())
	}
	if !latePathReady(all) {
		t.Fatal("the full probe table does not arm late paths")
	}
	for _, missing := range []string{"sched_process_exec_late", "sys_exit_execve", "sys_exit_rename"} {
		var rest []string
		for _, n := range all {
			if n != missing {
				rest = append(rest, n)
			}
		}
		if latePathReady(rest) {
			t.Errorf("armed without %s", missing)
		}
	}
}
