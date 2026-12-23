package ebpf

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// Marks of an event beside those in trace_types.go (wafio_trace.h):
//   - traceEvtPathCut (TRACE_EVT_PATH_CUT): the path fills Filename. Args holds
//     its length and last 255 bytes at traceTailOff, length 0 when not known;
//     longPath puts it together.
//   - traceEvtDir (TRACE_EVT_DIR): Args holds the directory a relative path
//     starts from, read during the syscall. A rename keeps its new path in Args
//     too, and the directory of the new dirfd from traceDirRename on.
//   - traceEvtArgsCut (TRACE_EVT_ARGS_CUT): the new path of a rename did not fit.
const (
	traceEvtPathCut uint32 = 1 << 12
	traceEvtDir     uint32 = 1 << 13
	traceEvtArgsCut uint32 = 1 << 14

	traceFilenameOff = 96 // struct wafio_event.filename

	traceTailOff   = 640
	traceDirName   = 64
	traceDirRename = 8
)

// recordedDir is the directory the kernel recorded with the event, "" without
// one.
func (r *RawTraceEvent) recordedDir() string {
	if r.ProcFlags&traceEvtDir == 0 {
		return ""
	}
	slots := r.Args[:]
	if r.EventType == TraceRename {
		slots = slots[traceDirRename*traceDirName:]
	}
	var names []string
	for slot := range slices.Chunk(slots, traceDirName) {
		if name := cString(slot); name != "" { // empty: a mount point
			names = append(names, name)
		}
	}
	slices.Reverse(names)
	return "/" + strings.Join(names, "/")
}

// longPath is a path that did not fit Filename. Up to twice that length it is
// whole; a longer one, or one whose end is not known, has a gap.
func (r *RawTraceEvent) longPath() (path string, length int, whole bool) {
	head := cString(r.Filename[:])
	length = int(binary.LittleEndian.Uint32(r.Args[traceTailOff:]))
	if length == 0 {
		return head, 0, false
	}
	tail := cString(r.Args[traceTailOff+8 : traceTailOff+8+len(r.Filename)])
	if missing := length - len(head); missing <= len(tail) {
		return head + tail[len(tail)-max(missing, 0):], length, true
	}
	return head + "/[...]/" + tail, length, false
}

// decodeMarkedArgs takes out of Args what the marks put there.
func decodeMarkedArgs(r *RawTraceEvent, te *TraceEvent) {
	cut := r.ProcFlags&traceEvtPathCut != 0
	if cut {
		var whole bool
		te.Filename, _, whole = r.longPath()
		te.PathUnresolved = !whole
	}
	switch {
	case r.EventType == TraceRename:
		te.Args = cString(r.Args[:])
	case isFileEventType(r.EventType):
		te.Args = ""
	case cut && (r.EventType == TraceExecve || r.EventType == TraceExecveat):
		te.Args = argsString(r.Args[:traceTailOff])
	}
}

// joinRecordedDir completes the relative paths of a file event that start from
// the directory the kernel recorded.
func joinRecordedDir(r *RawTraceEvent, te *TraceEvent) {
	dir := r.recordedDir()
	if dir == "" {
		return
	}
	if r.EventType == TraceRename {
		te.Args = joinRelative(dir, te.Args)
		if r.Detail != r.Aux {
			return
		}
	}
	if te.Filename != "" && !filepath.IsAbs(te.Filename) {
		te.Filename, te.Cwd = joinRelative(dir, te.Filename), dir
	}
}

// joinRelative is path below dir when path is relative.
func joinRelative(dir, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}

// describeMarks adds to the description what the marks say.
func describeMarks(r *RawTraceEvent, te *TraceEvent) {
	if r.ProcFlags&traceEvtArgsUnreadable != 0 {
		te.ArgsUnreadable = true
		switch r.EventType {
		case TraceOpen:
			te.Description += " [open_how unreadable: treated as read-write]"
		case TraceConnect, TraceBind, TraceSendto:
			te.Description += " [address unreadable]"
		default:
			te.Description += " [arguments unreadable]"
		}
	}
	if r.ProcFlags&traceEvtPathLate != 0 {
		if te.Filename == "" {
			te.ArgsUnreadable = te.ArgsUnreadable || r.EventType != TraceOpen
			te.Description += " [path unreadable]"
		} else {
			te.Description += " [path read at exit]"
		}
	}
	if r.ProcFlags&traceEvtPathCut != 0 && te.PathUnresolved {
		if _, n, _ := r.longPath(); n > 0 {
			te.Description += fmt.Sprintf(" [path of %d bytes, the middle is missing]", n)
		} else {
			te.Description += " [the end of the path is missing]"
		}
	}
	if r.ProcFlags&traceEvtArgsCut != 0 {
		te.Description += " [new path cut]"
	}
}

// policyView is the event of a ring record as stored policies and kill chains see
// it. A policy matches what it matched when it was written: a path as it read
// then. A policy with full coverage gets the event itself (PolicyEngine.evaluate).
func policyView(sample []byte, evt *TraceEvent) *TraceEvent {
	if len(sample) < TraceEventSizeWithIdentity {
		return evt
	}
	flags := binary.LittleEndian.Uint32(sample[TraceEventSize:])
	late := flags&traceEvtPathLate != 0 && evt.EventType != TraceOpen
	chown := evt.EventType == TraceChown && sample[traceFilenameOff] != '/' &&
		binary.LittleEndian.Uint32(sample[TraceEventSize+4:]) != atFDCWDDetail
	if !late && !chown && flags&traceEvtPathCut == 0 {
		return evt
	}
	r, err := ParseRawTraceEvent(sample)
	if err != nil {
		return evt
	}
	r.ProcFlags &^= traceEvtPathCut | traceEvtDir
	if chown { // it was taken as relative to the working directory
		r.ProcFlags &^= traceEvtDirfds
	}
	if late { // it was empty
		r.Filename[0] = 0
	}
	then := r.ToTraceEvent(0)
	view := *evt
	view.Filename, view.Cwd, view.PathUnresolved = then.Filename, then.Cwd, then.PathUnresolved
	view.Severity, view.SeverityName = then.Severity, then.SeverityName
	return &view
}
