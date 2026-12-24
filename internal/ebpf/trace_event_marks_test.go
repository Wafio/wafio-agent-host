package ebpf

import (
	"encoding/binary"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The Go side mirrors wafio_trace.h: a drifted bit or offset would read an event
// as something it is not, and a call without a name would hide what happened.
func TestEventMarksMatchHeader(t *testing.T) {
	data, err := os.ReadFile("bpf/wafio_trace.h")
	if err != nil {
		t.Fatal(err)
	}
	defines := map[string]uint64{}
	for _, m := range regexp.MustCompile(`(?m)^#define (TRACE_\w+)\s+(?:\(1u << (\d+)\)|(\d+))`).FindAllStringSubmatch(string(data), -1) {
		if m[2] != "" {
			bit, _ := strconv.Atoi(m[2])
			defines[m[1]] = 1 << bit
		} else {
			defines[m[1]], _ = strconv.ParseUint(m[3], 10, 64)
		}
	}
	for name, want := range map[string]uint64{
		"TRACE_EVT_PATH_CUT":      uint64(traceEvtPathCut),
		"TRACE_EVT_DIR":           uint64(traceEvtDir),
		"TRACE_EVT_ARGS_CUT":      uint64(traceEvtArgsCut),
		"TRACE_EVT_CALL_SHIFT":    traceEvtCallShift,
		"TRACE_TAIL_OFF":          traceTailOff,
		"TRACE_DIR_NAME":          traceDirName,
		"TRACE_DIR_RENAME":        traceDirRename,
		"TRACE_SHED_SHARE":        uint64(traceShedShare),
		"TRACE_CALL_DUP2":         uint64(traceCallDup2),
		"TRACE_CALL_MMAP":         uint64(traceCallMmap),
		"TRACE_CALL_TKILL":        uint64(traceCallTkill),
		"TRACE_PRIO_RULE_FULL":    uint64(traceRuleFull),
		"TRACE_CALL_FCHOWN":       uint64(traceCallFchown),
		"TRACE_CALL_FCHMOD":       uint64(traceCallFchmod),
		"TRACE_CALL_LINK":         uint64(traceCallLink),
		"TRACE_CALL_SYMLINK":      uint64(traceCallSymlink),
		"TRACE_CALL_PIDFD":        uint64(traceCallPidfd),
		"TRACE_CALL_ABI32":        uint64(traceCallABI32),
		"TRACE_CALL_UNASKED":      uint64(traceCallUnasked),
		"TRACE_EVT_FILE":          uint64(traceEvtFile),
		"TRACE_EVT_NAMELESS":      uint64(traceEvtNameless),
		"TRACE_EVT_NO_HOST_RIGHT": uint64(traceEvtNoHostRight),
	} {
		if got, ok := defines[name]; !ok || got != want {
			t.Errorf("%s = %d in wafio_trace.h (found %v), %d in Go", name, got, ok, want)
		}
	}
	calls := 0
	for name, n := range defines {
		if !strings.HasPrefix(name, "TRACE_CALL_") {
			continue
		}
		calls++
		if traceCallNames[uint32(n)] == "" {
			t.Errorf("%s has no name", name)
		}
	}
	if calls != len(traceCallNames) {
		t.Errorf("%d calls in wafio_trace.h, %d names", calls, len(traceCallNames))
	}
}

// putDir writes a directory as trace_record_dir does: leaf first, an empty name
// for a mount point.
func putDir(r *RawTraceEvent, first int, names ...string) {
	r.ProcFlags |= traceEvtDir
	for i, n := range names {
		copy(r.Args[(first+i)*traceDirName:], n)
	}
}

// putTail writes the end of a long path as trace_path_tail does.
func putTail(r *RawTraceEvent, path string) {
	r.ProcFlags |= traceEvtPathCut
	copy(r.Filename[:255], path)
	binary.LittleEndian.PutUint32(r.Args[traceTailOff:], uint32(len(path)))
	copy(r.Args[traceTailOff+8:], path[max(0, len(path)-255):])
}

// The directory the kernel recorded during the call names a relative path, not
// what /proc says when the event is read.
func TestRecordedDirectoryNamesRelativePaths(t *testing.T) {
	fakeProcCWD(t, 0, nil)

	open := RawTraceEvent{EventType: TraceOpen, Detail: atFDCWDDetail}
	copy(open.Filename[:], "../conf/app.ini")
	putDir(&open, 0, "sub", "", "app", "srv") // /srv/app is a mount point
	if te := open.ToTraceEvent(0); te.Filename != "/srv/app/conf/app.ini" || te.Cwd != "/srv/app/sub" || te.Args != "" {
		t.Errorf("open: %q from %q, args %q", te.Filename, te.Cwd, te.Args)
	}

	rename := RawTraceEvent{EventType: TraceRename, Detail: atFDCWDDetail, Aux: atFDCWDDetail, ProcFlags: traceEvtDirfds}
	copy(rename.Filename[:], "old")
	copy(rename.Args[:], "new")
	putDir(&rename, traceDirRename, "srv")
	if te := rename.ToTraceEvent(0); te.Filename != "/srv/old" || te.Args != "/srv/new" {
		t.Errorf("rename: %q to %q", te.Filename, te.Args)
	}

	// The text of a symlink starts from the link.
	link := RawTraceEvent{EventType: TraceRename, Detail: atFDCWDDetail, Aux: 5, ProcFlags: traceEvtDirfds | traceCallSymlink<<traceEvtCallShift}
	copy(link.Filename[:], "../etc/passwd")
	copy(link.Args[:], "l")
	putDir(&link, traceDirRename, "tmp")
	if te := link.ToTraceEvent(0); te.Filename != "/etc/passwd" || te.Args != "/tmp/l" || te.Description != "Symlink: l leads to ../etc/passwd" {
		t.Errorf("symlink: %q to %q, %q", te.Args, te.Filename, te.Description)
	}

	fchmod := RawTraceEvent{EventType: TraceChmod, Flags: 0o4755, ProcFlags: traceCallFchmod << traceEvtCallShift}
	putDir(&fchmod, 0, "tool", "bin")
	if te := fchmod.ToTraceEvent(0); te.Filename != "/bin/tool" || te.Description != "Changed permissions of /bin/tool to 4755 [fchmod]" {
		t.Errorf("fchmod: %q, %q", te.Filename, te.Description)
	}
}

// A call on a descriptor whose path the kernel did not record takes it from /proc,
// and says so when the descriptor is gone.
func TestDescriptorNamesTheFile(t *testing.T) {
	const deep = "/srv/a/deep/tool"
	fakeProcFD(t, 4242, 5, deep)
	for _, r := range []RawTraceEvent{
		{PID: 4242, EventType: TraceChmod, Detail: 5, ProcFlags: traceCallFchmod << traceEvtCallShift},
		{PID: 4242, EventType: TraceChown, Aux: 5, ProcFlags: traceCallFchown << traceEvtCallShift},
	} {
		if te := r.ToTraceEvent(0); te.Filename != deep || te.PathUnresolved {
			t.Errorf("%s: %q, unresolved %v", te.EventName, te.Filename, te.PathUnresolved)
		}
		r.PID = 4243
		if te := r.ToTraceEvent(0); te.Filename != "" || !te.PathUnresolved {
			t.Errorf("%s without its descriptor: %q, unresolved %v", te.EventName, te.Filename, te.PathUnresolved)
		}
	}
}

// A path longer than the event holds is put together from its two ends, and says
// so when a part is missing.
func TestLongPathKeepsItsEnd(t *testing.T) {
	whole := "/tmp/" + strings.Repeat("d/", 150) + "shadow"
	r := RawTraceEvent{EventType: TraceUnlink}
	putTail(&r, whole)
	if te := r.ToTraceEvent(0); te.Filename != whole || te.PathUnresolved || strings.Contains(te.Description, "missing") {
		t.Errorf("path of %d bytes: %q, unresolved %v, %q", len(whole), te.Filename, te.PathUnresolved, te.Description)
	}

	exact := "/" + strings.Repeat("e", 254)
	r = RawTraceEvent{EventType: TraceUnlink}
	putTail(&r, exact)
	if te := r.ToTraceEvent(0); te.Filename != exact || te.PathUnresolved {
		t.Errorf("path of 255 bytes: %q", te.Filename)
	}

	gap := "/tmp/" + strings.Repeat("d/", 400) + "shadow"
	r = RawTraceEvent{EventType: TraceExecve}
	putTail(&r, gap)
	copy(r.Args[:], "argument")
	te := r.ToTraceEvent(0)
	if !strings.HasPrefix(te.Filename, "/tmp/d/") || !strings.HasSuffix(te.Filename, "/shadow") || !te.PathUnresolved ||
		te.Args != "argument" || !strings.Contains(te.Description, "[path of 811 bytes, the middle is missing]") {
		t.Errorf("path of %d bytes: %q args %q, %q", len(gap), te.Filename, te.Args, te.Description)
	}

	r = RawTraceEvent{EventType: TraceUnlink, ProcFlags: traceEvtPathCut}
	copy(r.Filename[:255], gap)
	if te := r.ToTraceEvent(0); !te.PathUnresolved || !strings.HasSuffix(te.Description, "[the end of the path is missing]") {
		t.Errorf("path without its end: unresolved %v, %q", te.PathUnresolved, te.Description)
	}
}

// An event whose path or address could not be read says so, for every type.
func TestUnreadableArgumentsAreMarked(t *testing.T) {
	for _, tc := range []struct {
		raw  RawTraceEvent
		want string
	}{
		{RawTraceEvent{EventType: TraceConnect, ProcFlags: traceEvtArgsUnreadable}, "[address unreadable]"},
		{RawTraceEvent{EventType: TraceExecve, ProcFlags: traceEvtArgsUnreadable}, "[arguments unreadable]"},
		{RawTraceEvent{EventType: TraceExecve, ProcFlags: traceEvtPathLate}, "[path unreadable]"},
		{RawTraceEvent{EventType: TraceUnlink, ProcFlags: traceEvtPathLate}, "[path unreadable]"},
	} {
		if te := tc.raw.ToTraceEvent(0); !te.ArgsUnreadable || !strings.HasSuffix(te.Description, tc.want) {
			t.Errorf("%s: unreadable %v, %q", te.EventName, te.ArgsUnreadable, te.Description)
		}
	}
}

// The alert for events over the share of one user is HIGH and says that they were
// of any severity.
func TestShedAlertNamesTheShare(t *testing.T) {
	evt, ok := traceShedAlert(nil, map[uint32]uint64{traceShedShare: 7, TraceOpen: 3}, 1, time.Unix(0, 0))
	if !ok || evt.Severity != SevHigh || !strings.Contains(evt.Description, "3 low-severity events") || !strings.Contains(evt.Description, "7 events of any severity") {
		t.Errorf("alert %v: %s %q", ok, evt.SeverityName, evt.Description)
	}
}
