//go:build linux

package ebpf

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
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
	} {
		for i, action := range []string{"alert", "simulate", "kill", "alert", "simulate", "kill"} {
			full := i >= 3
			t.Run(fmt.Sprintf("%s, %s, full coverage %v", tc.name, action, full), func(t *testing.T) {
				tm := &TraceManager{policyEngine: NewPolicyEngine()}
				p := EnforcementPolicy{Name: tc.name, Enabled: true, Action: action, KillAcknowledged: true, MatchFilename: tc.file, MatchComm: "a"}
				if tc.event != "" {
					p.EventTypes = []string{tc.event}
				}
				p = *addPolicy(t, tm.policyEngine, p)
				tm.policyEngine.fullCoverage = map[uint32]bool{p.ID: full}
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
