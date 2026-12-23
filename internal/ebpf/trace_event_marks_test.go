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
// as something it is not.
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
		"TRACE_EVT_PATH_CUT": uint64(traceEvtPathCut),
		"TRACE_EVT_DIR":      uint64(traceEvtDir),
		"TRACE_EVT_ARGS_CUT": uint64(traceEvtArgsCut),
		"TRACE_TAIL_OFF":     traceTailOff,
		"TRACE_DIR_NAME":     traceDirName,
		"TRACE_DIR_RENAME":   traceDirRename,
		"TRACE_SHED_SHARE":   uint64(traceShedShare),
	} {
		if got, ok := defines[name]; !ok || got != want {
			t.Errorf("%s = %d in wafio_trace.h (found %v), %d in Go", name, got, ok, want)
		}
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
