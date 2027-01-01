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
//     too, and the directory of the new dirfd from traceDirRename on; an exec keeps
//     its arguments before that slot. With an empty Filename (fchmod, fchown) it is
//     the path of the file itself.
//   - traceEvtArgsCut (TRACE_EVT_ARGS_CUT): the new path of a rename did not fit.
//   - traceEvtFile (TRACE_EVT_FILE): the kernel named the file an open reached. A path
//     other than the one in Filename follows the event (openedFile).
//   - traceEvtNameless (TRACE_EVT_NAMELESS): the path of that file is not known. A handle
//     opened it, or the path is longer than the kernel records.
//   - traceEvtNoHostRight (TRACE_EVT_NO_HOST_RIGHT): the call was made in a user
//     namespace and gives no right on the host (reportNoHostRight).
//   - traceEvtDetectOnly (TRACE_EVT_DETECT_ONLY): a mode, owner or ID call of a
//     32-bit program, or a socket, bind or listen of io_uring. No Kill policy
//     kills for it.
//   - bits 24 to 31 (traceEvtCallShift): the call behind the event, when policies
//     made for its type did not cover it (traceCallNames).
const (
	traceEvtPathCut   uint32 = 1 << 12
	traceEvtDir       uint32 = 1 << 13
	traceEvtArgsCut   uint32 = 1 << 14
	traceEvtFile      uint32 = 1 << 15
	traceEvtNameless  uint32 = 1 << 16
	traceEvtCallShift        = 24

	traceEvtNoHostRight uint32 = 1 << 17
	traceEvtDetectOnly  uint32 = 1 << 18

	traceAddrOff     = 64  // struct wafio_event.addr
	traceFilenameOff = 96  // struct wafio_event.filename
	traceArgsOff     = 352 // struct wafio_event.args

	traceTailOff   = 640
	traceDirName   = 64
	traceDirRename = 8
)

// TRACE_CALL_* values the agent treats in a way of their own.
const (
	traceCallDup2    uint32 = 5
	traceCallMmap    uint32 = 6
	traceCallFchown  uint32 = 11
	traceCallFchmod  uint32 = 12
	traceCallTkill   uint32 = 14
	traceCallLink    uint32 = 19
	traceCallSymlink uint32 = 20
	traceCallPidfd   uint32 = 16
	traceCallABI32   uint32 = 22
	traceCallUnasked uint32 = 26
)

// traceCallNames names the TRACE_CALL_* values.
var traceCallNames = map[uint32]string{
	1: "setreuid", 2: "setresuid", 3: "setregid", 4: "setresgid", traceCallDup2: "dup2", traceCallMmap: "mmap",
	7: "pkey_mprotect", 8: "move_mount", 9: "chown", 10: "lchown", traceCallFchown: "fchown", traceCallFchmod: "fchmod",
	13: "tgkill", traceCallTkill: "tkill, a thread ID", 15: "rt_sigqueueinfo", traceCallPidfd: "pidfd_send_signal",
	17: "sendmsg", 18: "accept", traceCallLink: "link", traceCallSymlink: "symlink",
	21: "send with MSG_FASTOPEN", traceCallABI32: "32-bit call", 23: "seen when the kernel opened the file",
	24: "seen when the kernel connected", 25: "32-bit call", traceCallUnasked: "opened by the kernel, no call named the file",
	27: "io_uring",
}

func (r *RawTraceEvent) call() uint32 { return r.ProcFlags >> traceEvtCallShift }

// recordedDir is the directory the kernel recorded with the event, "" without
// one.
func (r *RawTraceEvent) recordedDir() string {
	if r.ProcFlags&traceEvtDir == 0 {
		return ""
	}
	slots := r.Args[:]
	if r.EventType == TraceRename || isExecEventType(r.EventType) {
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

// openedFile is the path of the file an open reached, "" when it is not known or the
// one in Filename. It is what a ring record has behind the event.
func openedFile(sample []byte) string {
	base := recordBase(sample)
	if len(sample) <= base {
		return ""
	}
	return cString(sample[base:])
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

// decodeMarkedArgs takes out of Args what the marks put there, writes the numbers of
// an mprotect as text, and names the file of a call that has only a descriptor.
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
		switch r.call() {
		case traceCallFchmod:
			te.Filename, te.PathUnresolved = r.descriptorPath(r.Detail)
		case traceCallFchown:
			te.Filename, te.PathUnresolved = r.descriptorPath(r.Aux)
		}
	case cut && isExecEventType(r.EventType):
		te.Args = argsString(r.Args[:traceTailOff])
	case r.ProcFlags&traceEvtDir != 0 && isExecEventType(r.EventType):
		te.Args = argsString(r.Args[:traceDirRename*traceDirName])
	case r.EventType == TraceMprotect:
		addr, length := binary.LittleEndian.Uint64(r.Args[:]), binary.LittleEndian.Uint64(r.Args[8:])
		te.Args = fmt.Sprintf("%d bytes at %#x", length, addr)
	}
}

// descriptorPath is the path of a call that names its file by descriptor: the one
// the kernel recorded or, for a path too deep for that, what /proc has now. Reading
// the link of a descriptor does not wait for the file system the file is on.
func (r *RawTraceEvent) descriptorPath(fd uint32) (path string, unresolved bool) {
	if path = r.recordedDir(); path != "" {
		return path, false
	}
	path, ok := dirfdPath(r.PID, fd)
	return path, !ok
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
	switch call := r.call(); call {
	case 0:
	case traceCallABI32:
		abi := "a 32-bit"
		if r.Flags&0x40000000 != 0 {
			abi = "an x32"
		}
		te.Description = fmt.Sprintf("Process made %s system call (number %d), the first since it started", abi, r.Flags&^0x40000000)
	case traceCallLink:
		te.Description = fmt.Sprintf("Linked: %s as %s", te.Filename, te.Args)
	case traceCallSymlink:
		te.Description = fmt.Sprintf("Symlink: %s leads to %s", te.Args, te.Filename)
	case traceCallPidfd:
		te.Description = fmt.Sprintf("Sent signal %d through pidfd %d", r.Detail, r.Flags)
	default:
		if name := traceCallNames[call]; name != "" {
			te.Description += " [" + name + "]"
		}
	}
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
	if r.ProcFlags&traceEvtNameless != 0 {
		te.Description += " [the path of the file is not known]"
	}
}

// recordMarks is what a ring record says of its event that a TraceEvent does not.
type recordMarks struct {
	flags    uint32 // proc_flags
	file     string // openedFile
	returned uint64 // kernel time an open returned, 0 when the record has none
}

// at is the kernel time a Kill policy or chain judges the event by. An open
// that waited, as on a FIFO, succeeded when it returned.
func (m recordMarks) at(evt *TraceEvent) uint64 { return max(evt.MonotonicNs, m.returned) }

// eventMarks reads the marks of a ring record; one of an older object has none.
func eventMarks(sample []byte) recordMarks {
	if len(sample) < TraceEventSizeWithIdentity {
		return recordMarks{}
	}
	m := recordMarks{flags: binary.LittleEndian.Uint32(sample[TraceEventSize:]), file: openedFile(sample)}
	if m.flags&traceEvtOpenResult != 0 {
		m.returned = binary.LittleEndian.Uint64(sample[traceAddrOff:])
	}
	return m
}

// reportNoHostRight makes the event of a call that gives no right on the host LOW.
// The record has the severity that the call has on the host, so that policies and kill
// chains judge it first; an event that one of them acted on keeps it.
func reportNoHostRight(evt *TraceEvent, marks recordMarks) {
	if marks.flags&traceEvtNoHostRight != 0 && evt.Action == ActionMonitor {
		evt.Severity, evt.SeverityName = SevLow, severityName(SevLow)
	}
}

// policyView is the event of a ring record as stored policies and kill chains see
// it, nil when they do not see it. A policy matches what it matched when it was
// written: not a call its event type did not stand for then, and a path as it read
// then. A policy with full coverage gets the event itself (PolicyEngine.evaluate).
func policyView(sample []byte, evt *TraceEvent) *TraceEvent {
	flags := eventMarks(sample).flags
	if flags>>traceEvtCallShift != 0 {
		return nil
	}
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
