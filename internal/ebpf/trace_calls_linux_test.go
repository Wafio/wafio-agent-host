//go:build linux && amd64

package ebpf

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// execHelperEnv names the directory TestTraceExecHelper works in.
const execHelperEnv = "WAFIO_TRACE_EXEC_HELPER"

// tracedCall is a system call and the event it has to leave.
type tracedCall struct {
	name string
	do   func()
	typ  uint32
	sev  uint32
	path string // Filename
	args string // Args
}

// A relative path starts from the directory of the moment of the call, which is not
// the working directory any more when the event is read. A long one keeps its end, and
// one on a page that is not in memory is read when the call is done.
func TestKernelTraceCalls(t *testing.T) {
	coll, events := attachedTrace(t)
	setTraceCtl(t, coll, traceOpenCtl{Late: 1})

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dirfd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	cwd := unix.AT_FDCWD
	str := func(s string) uintptr {
		b, err := unix.BytePtrFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { runtime.KeepAlive(b) })
		return uintptr(unsafe.Pointer(b))
	}
	sys := func(nr uintptr, a ...uintptr) func() {
		var v [6]uintptr
		copy(v[:], a)
		return func() { _, _, _ = unix.Syscall6(nr, v[0], v[1], v[2], v[3], v[4], v[5]) }
	}
	// in runs do in dir and leaves it at once.
	in := func(do func()) func() {
		return func() {
			if err := unix.Chdir(dir); err != nil {
				t.Fatal(err)
			}
			do()
			_ = unix.Chdir(other)
		}
	}
	page := func(name, path string) uintptr { return untouchedPage(t, dir, name, path) }
	long, longer := "/tmp/"+strings.Repeat("a/", 150)+"end", "/tmp/"+strings.Repeat("a/", 400)+"end"

	for _, tc := range []tracedCall{
		{name: "fchownat of a directory descriptor", do: sys(unix.SYS_FCHOWNAT, uintptr(dirfd), str("f"), 0, 0, 0), typ: TraceChown, sev: SevHigh, path: file},

		{name: "relative open", do: in(sys(unix.SYS_OPENAT, uintptr(cwd), str("no-such-file"), 0)), typ: TraceOpen, path: dir + "/no-such-file"},
		{name: "open of a 308 byte path", do: sys(unix.SYS_OPENAT, uintptr(cwd), str(long), 0), typ: TraceOpen, path: long},
		{name: "open of an 808 byte path", do: sys(unix.SYS_OPENAT, uintptr(cwd), str(longer), 0), typ: TraceOpen, path: filepath.Clean(longer[:255] + "/[...]/" + longer[len(longer)-255:])},

		{name: "unlink of a path on an untouched page", do: sys(unix.SYS_UNLINK, page("unlink", "/no-such-file")), typ: TraceUnlink, sev: SevLow, path: "/no-such-file"},
		{name: "rename of paths on untouched pages", do: sys(unix.SYS_RENAMEAT2, uintptr(cwd), page("old", "/no-old"), uintptr(cwd), page("new", "/no-new"), 0), typ: TraceRename, sev: SevLow, path: "/no-old", args: "/no-new"},
		{name: "chmod of a path on an untouched page", do: sys(unix.SYS_CHMOD, page("chmod", "/no-such-file"), 0o644), typ: TraceChmod, sev: SevLow, path: "/no-such-file"},
		{name: "execve of paths on untouched pages", do: sys(unix.SYS_EXECVE, page("exec", "/no-such-file"), 0, 0), typ: TraceExecve, path: "/no-such-file"},
	} {
		t.Run(tc.name, func(t *testing.T) { checkCall(t, events, tc) })
	}
}

// An exec whose path and arguments no page holds yet is recorded with the
// kernel's own copies, from any thread: the exec gives the thread the ID of the
// process.
func TestKernelTraceExecOnUntouchedPages(t *testing.T) {
	coll, events := attachedTrace(t)
	setTraceCtl(t, coll, traceOpenCtl{Late: 1})
	program, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true binary")
	}
	dir := t.TempDir()
	if err := os.Symlink(program, filepath.Join(dir, "true")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTraceExecHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), execHelperEnv+"="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v %s", err, out)
	}
	for _, e := range processEvents(events, cmd.Process.Pid) {
		if e.EventType != TraceExecve || e.ProcFlags&traceEvtPathLate == 0 {
			continue
		}
		te := e.ToTraceEvent(0)
		if te.Filename != filepath.Join(dir, "true") || te.Args != "first second" || te.ArgsUnreadable {
			t.Errorf("exec recorded as %q %q, marks %#x", te.Filename, te.Args, e.ProcFlags)
		}
		return
	}
	t.Error("no exec event with a late path")
}

// TestTraceExecHelper is the child of the test above: a thread that does not lead
// the process runs a program from untouched pages.
func TestTraceExecHelper(t *testing.T) {
	dir := os.Getenv(execHelperEnv)
	if dir == "" {
		t.Skip("runs as the child of the test above")
	}
	path := untouchedPage(t, dir, "path", filepath.Join(dir, "true"))
	argv := []uintptr{path, untouchedPage(t, dir, "one", "first"), untouchedPage(t, dir, "two", "second"), 0}
	for {
		runtime.LockOSThread()
		if unix.Gettid() != os.Getpid() {
			break
		}
		next := make(chan struct{})
		go func() { runtime.LockOSThread(); close(next); select {} }()
		<-next
		runtime.UnlockOSThread()
		runtime.Gosched()
	}
	_, _, errno := unix.Syscall(unix.SYS_EXECVE, path, uintptr(unsafe.Pointer(&argv[0])), 0)
	t.Fatal(errno)
}

// attachedTrace loads the trace object with every probe attached, exporting
// every event.
func attachedTrace(t *testing.T) (*cebpf.Collection, *ringbuf.Reader) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("attaching the trace programs needs root")
	}
	coll := traceObjectCollection(t)
	if err := coll.Maps["trace_config_map"].Update(uint32(0), [8]uint32{1, ^uint32(0)}, cebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	events, err := ringbuf.NewReader(coll.Maps["trace_events"])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = events.Close() })
	attachTraceProbes(t, coll)
	return coll, events
}

// attachTraceProbes attaches every probe of the table that the kernel has, as the
// manager does, until the test ends.
func attachTraceProbes(t *testing.T, coll *cebpf.Collection) {
	t.Helper()
	for _, p := range traceProbes {
		var l link.Link
		var err error
		if p.kprobeTwin && tracepointCopiesUser(p.group, p.name) {
			l, err = link.Kprobe(syscallWrapperSymbol(runtime.GOARCH, p.syscall()), coll.Programs[p.kprobeFuncName()], nil)
		} else {
			l, err = attachProbe(p, coll.Programs[p.funcName])
		}
		if p.mayBeAbsent && errors.Is(err, os.ErrNotExist) {
			t.Logf("%s is not in this kernel", p.name)
			continue
		}
		if err != nil {
			t.Fatalf("%s not attached: %v", p.name, err)
		}
		t.Cleanup(func() { _ = l.Close() })
	}
}

func setTraceCtl(t *testing.T, coll *cebpf.Collection, ctl traceOpenCtl) {
	t.Helper()
	if err := coll.Maps["trace_open_ctl"].Put(uint32(0), ctl); err != nil {
		t.Fatal(err)
	}
}

func checkCall(t *testing.T, events *ringbuf.Reader, tc tracedCall) {
	t.Helper()
	if msg := matchCall(events, tc); msg != "" {
		t.Error(msg)
	}
}

// matchCall runs the call and says what is wrong with the events it left.
func matchCall(events *ringbuf.Reader, tc tracedCall) string {
	drainEvents(events)
	tc.do()
	var seen strings.Builder
	matched := 0
	for _, e := range processEvents(events, os.Getpid()) {
		if e.EventType != tc.typ {
			continue
		}
		te := e.ToTraceEvent(0)
		if (tc.sev == 0 || te.Severity == tc.sev) && (tc.path == "" || te.Filename == tc.path) && (tc.args == "" || te.Args == tc.args) {
			matched++
		}
		seen.WriteString("\n  " + te.SeverityName + " " + te.Filename + " | " + te.Args + " | " + te.Description)
	}
	if matched != 1 {
		return fmt.Sprintf("%d such events of:%s", matched, seen.String())
	}
	return ""
}

// processEvents reads what the ring has of a process, until it is quiet.
func processEvents(events *ringbuf.Reader, pid int) []*RawTraceEvent {
	var out []*RawTraceEvent
	for {
		events.SetDeadline(time.Now().Add(50 * time.Millisecond))
		rec, err := events.Read()
		if err != nil {
			return out
		}
		if e, err := ParseRawTraceEvent(rec.RawSample); err == nil && int(e.PID) == pid {
			out = append(out, e)
		}
	}
}
