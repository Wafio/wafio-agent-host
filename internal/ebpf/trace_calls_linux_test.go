//go:build linux && amd64

package ebpf

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// execHelperEnv names the directory TestTraceExecHelper works in, "wait" for a
// process that does nothing, or a call and its file.
const execHelperEnv = "WAFIO_TRACE_EXEC_HELPER"

// tracedCall is a system call and the event it has to leave.
type tracedCall struct {
	name string
	do   func()
	typ  uint32
	call uint32 // TRACE_CALL_*
	sev  uint32
	path string // Filename
	args string // Args
	none bool   // ordinary use: no event of this type and call
}

// Every call that does what a traced one does leaves the same event, marked with
// its own name, and the ordinary use of the busy ones leaves none. The paths are
// the ones the kernel resolved: a relative one starts from the directory of the
// moment of the call, which is not the working directory any more when the event
// is read.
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
	fd, err := unix.Open(file, unix.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	dirfd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	socket := func(family, kind, proto int) int {
		fd, err := unix.Socket(family, kind|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, proto)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}
	sink := socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err := unix.Bind(sink, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	bound, err := unix.Getsockname(sink)
	if err != nil {
		t.Fatal(err)
	}
	to := bound.(*unix.SockaddrInet4)
	to6 := &unix.SockaddrInet6{Addr: [16]byte{15: 1}, Port: 9}
	mapped := &unix.SockaddrInet6{Addr: [16]byte{10: 0xff, 11: 0xff, 12: 127, 15: 1}, Port: 9}
	udp, udp6, raw := socket(unix.AF_INET, unix.SOCK_DGRAM, 0), socket(unix.AF_INET6, unix.SOCK_DGRAM, 0), socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	connected, listener, local := socket(unix.AF_INET, unix.SOCK_DGRAM, 0), socket(unix.AF_INET, unix.SOCK_STREAM, 0), socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err := errors.Join(unix.Connect(connected, to), unix.Listen(listener, 1),
		unix.Bind(local, &unix.SockaddrUnix{Name: "@" + dir}), unix.Listen(local, 1)); err != nil {
		t.Fatal(err)
	}
	// The second message of a sendmmsg names an address, the first does not.
	payload, sa := [1]byte{1}, unix.RawSockaddrInet4{Family: unix.AF_INET, Port: bits.ReverseBytes16(uint16(to.Port)), Addr: to.Addr}
	iov := unix.Iovec{Base: &payload[0], Len: 1}
	messages := [2]struct {
		hdr unix.Msghdr
		len uint64
	}{{hdr: unix.Msghdr{Iov: &iov, Iovlen: 1}}, {hdr: unix.Msghdr{Iov: &iov, Iovlen: 1, Name: (*byte)(unsafe.Pointer(&sa)), Namelen: unix.SizeofSockaddrInet4}}}
	child := exec.Command(os.Args[0], "-test.run=^TestTraceExecHelper$", "-test.count=1")
	child.Env = append(os.Environ(), execHelperEnv+"=wait")
	if _, err := child.StdinPipe(); err != nil { // the child waits for its end
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	pid, cont := uintptr(child.Process.Pid), uintptr(unix.SIGCONT)
	pidfd, err := unix.PidfdOpen(child.Process.Pid, 0)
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
	siginfo := [128]byte{8: 0xff, 9: 0xff, 10: 0xff, 11: 0xff} // si_code SI_QUEUE
	info := uintptr(unsafe.Pointer(&siginfo))
	long, longer := "/tmp/"+strings.Repeat("a/", 150)+"end", "/tmp/"+strings.Repeat("a/", 400)+"end"
	// A file too deep, and one with a name too long, for the recorded directory.
	deep, name70 := filepath.Join(dir, strings.Repeat("d/", 20), "f"), filepath.Join(dir, strings.Repeat("n", 70))
	if err := os.MkdirAll(filepath.Dir(deep), 0o755); err != nil {
		t.Fatal(err)
	}
	open := func(path string) uintptr {
		fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return uintptr(fd)
	}
	// protected runs do while the kernel has this process in the protected set.
	protected := func(do func()) func() {
		return func() {
			set, self := coll.Maps["trace_protected_tgids"], uint32(os.Getpid())
			if err := set.Put(self, startTicksOfPID(t, os.Getpid())); err != nil {
				t.Fatal(err)
			}
			do()
			_ = set.Delete(self)
		}
	}

	for _, tc := range []tracedCall{
		{name: "tgkill", do: sys(unix.SYS_TGKILL, pid, pid, cont), typ: TraceKill, call: 13},
		{name: "tkill", do: sys(unix.SYS_TKILL, pid, cont), typ: TraceKill, call: 14},
		{name: "rt_sigqueueinfo", do: sys(unix.SYS_RT_SIGQUEUEINFO, pid, cont, info), typ: TraceKill, call: 15},
		{name: "pidfd_send_signal", do: sys(unix.SYS_PIDFD_SEND_SIGNAL, uintptr(pidfd), cont), typ: TraceKill, call: 16},
		{name: "pidfd_send_signal of signal 0", do: sys(unix.SYS_PIDFD_SEND_SIGNAL, uintptr(pidfd), 0), typ: TraceKill, call: 16, none: true},
		{name: "tgkill of an own thread", do: func() { _ = unix.Tgkill(os.Getpid(), unix.Gettid(), unix.SIGCONT) }, typ: TraceKill, call: 13, none: true},

		{name: "link", do: in(sys(unix.SYS_LINK, str("f"), str("hard"))), typ: TraceRename, call: 19, sev: SevLow, path: file, args: dir + "/hard"},
		{name: "linkat", do: sys(unix.SYS_LINKAT, uintptr(cwd), str(file), uintptr(dirfd), str("hard2")), typ: TraceRename, call: 19, sev: SevLow, path: file, args: dir + "/hard2"},
		{name: "symlink", do: in(sys(unix.SYS_SYMLINK, str("f"), str("soft"))), typ: TraceRename, call: 20, sev: SevLow, path: file, args: dir + "/soft"},
		{name: "symlinkat", do: sys(unix.SYS_SYMLINKAT, str("/etc/hostname"), uintptr(dirfd), str("soft2")), typ: TraceRename, call: 20, sev: SevLow, path: "/etc/hostname", args: dir + "/soft2"},

		{name: "fchownat of a directory descriptor", do: sys(unix.SYS_FCHOWNAT, uintptr(dirfd), str("f"), 0, 0, 0), typ: TraceChown, sev: SevHigh, path: file},
		{name: "chown", do: in(sys(unix.SYS_CHOWN, str("f"), 1, 1)), typ: TraceChown, call: 9, sev: SevLow, path: file},
		{name: "lchown", do: in(sys(unix.SYS_LCHOWN, str("f"), 0, 0)), typ: TraceChown, call: 10, sev: SevLow, path: file},
		{name: "fchown", do: sys(unix.SYS_FCHOWN, uintptr(fd), 1, 1), typ: TraceChown, call: 11, sev: SevLow, path: file},
		{name: "fchown to the owner it has", do: sys(unix.SYS_FCHOWN, uintptr(fd), 1, 1), typ: TraceChown, call: 11, none: true},
		{name: "fchmod set-ID", do: sys(unix.SYS_FCHMOD, uintptr(fd), 0o4755), typ: TraceChmod, call: 12, sev: SevMedium, path: file},
		{name: "fchmod of a deep file", do: sys(unix.SYS_FCHMOD, open(deep), 0o755), typ: TraceChmod, call: 12, sev: SevLow, path: deep},
		{name: "fchown of a long name", do: sys(unix.SYS_FCHOWN, open(name70), 1, 1), typ: TraceChown, call: 11, sev: SevLow, path: name70},
		{name: "fchmod that adds nothing", do: sys(unix.SYS_FCHMOD, uintptr(fd), 0o644), typ: TraceChmod, call: 12, none: true},

		{name: "dup2 of a network socket", do: onStdin(t, tcp), typ: TraceDup, call: 5, sev: SevMedium},
		{name: "dup2 of a file", do: onStdin(t, fd), typ: TraceDup, call: 5, none: true},
		{name: "dup2 of a listening socket", do: onStdin(t, listener), typ: TraceDup, call: 5, none: true},
		{name: "dup2 by a protected process", do: protected(onStdin(t, tcp)), typ: TraceDup, call: 5, none: true},
		{name: "mmap writable and executable", do: mapPage(unix.PROT_WRITE|unix.PROT_EXEC, unix.MAP_PRIVATE|unix.MAP_ANON), typ: TraceMprotect, call: 6, sev: SevLow},
		{name: "shared mmap writable and executable", do: mapPage(unix.PROT_WRITE|unix.PROT_EXEC, unix.MAP_SHARED|unix.MAP_ANON), typ: TraceMprotect, call: 6, sev: SevMedium},
		{name: "mmap executable", do: mapPage(unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE|unix.MAP_ANON), typ: TraceMprotect, call: 6, none: true},
		{name: "pkey_mprotect", do: sys(unix.SYS_PKEY_MPROTECT, 0, 4096, 7, ^uintptr(0)), typ: TraceMprotect, call: 7, sev: SevMedium},
		{name: "move_mount", do: sys(unix.SYS_MOVE_MOUNT, ^uintptr(0), str("/no-such-mount"), uintptr(cwd), str("/mnt")), typ: TraceMount, call: 8, sev: SevMedium, path: "/no-such-mount", args: "/mnt"},

		{name: "accept", do: sys(unix.SYS_ACCEPT, uintptr(listener)), typ: TraceAccept, call: 18},
		{name: "accept4", do: sys(unix.SYS_ACCEPT4, uintptr(listener)), typ: TraceAccept},
		{name: "accept4 is not an accept too", do: sys(unix.SYS_ACCEPT4, uintptr(listener)), typ: TraceAccept, call: 18, none: true},
		{name: "accept on a unix socket", do: sys(unix.SYS_ACCEPT, uintptr(local)), typ: TraceAccept, call: 18, none: true},
		{name: "sendmsg with an address", do: func() { _ = unix.Sendmsg(udp, []byte{1}, nil, to, 0) }, typ: TraceSendto, call: 17},
		{name: "sendmsg on a connected socket", do: func() { _ = unix.Sendmsg(connected, []byte{1}, nil, nil, 0) }, typ: TraceSendto, call: 17, none: true},
		{name: "write on a connected socket", do: func() { _, _ = unix.Write(connected, []byte{1}) }, typ: TraceSendto, call: 17, none: true},
		{name: "sendmmsg with an address in its second message", do: sys(unix.SYS_SENDMMSG, uintptr(connected), uintptr(unsafe.Pointer(&messages[0])), 2, 0), typ: TraceSendto, call: 17},
		{name: "sendmsg over IPv6", do: func() { _ = unix.Sendmsg(udp6, []byte{1}, nil, to6, 0) }, typ: TraceSendto, call: 17},
		{name: "sendmsg to an IPv4 address on an IPv6 socket", do: func() { _ = unix.Sendmsg(udp6, []byte{1}, nil, mapped, 0) }, typ: TraceSendto, call: 17},
		{name: "sendmsg on a raw socket", do: func() { _ = unix.Sendmsg(raw, []byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0}, nil, to, 0) }, typ: TraceSendto, call: 17},
		{name: "sendto", do: func() { _ = unix.Sendto(udp, []byte{1}, 0, to) }, typ: TraceSendto},
		{name: "sendto is not a sendmsg too", do: func() { _ = unix.Sendto(udp, []byte{1}, 0, to) }, typ: TraceSendto, call: 17, none: true},
		{name: "connect", do: func() { _ = unix.Connect(tcp, to) }, typ: TraceConnect},
		{name: "sendto that connects", do: func() { _ = unix.Sendto(socket(unix.AF_INET, unix.SOCK_STREAM, 0), []byte{1}, unix.MSG_FASTOPEN, to) }, typ: TraceConnect, call: 21},
		{name: "sendmsg that connects", do: func() {
			_ = unix.Sendmsg(socket(unix.AF_INET, unix.SOCK_STREAM, 0), []byte{1}, nil, to, unix.MSG_FASTOPEN)
		}, typ: TraceConnect, call: 21},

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

	// The credential calls change one thread, which ends with its goroutine.
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		keep := ^uintptr(0)
		setUIDs, setGIDs := sys(unix.SYS_SETRESUID, 1000, 1000, 1000), sys(unix.SYS_SETRESGID, 1000, 1000, 1000)
		// keepCaps says whether a change to an ordinary user keeps the capabilities.
		keepCaps := func(on uintptr) {
			const secbitNoSetuidFixup = 1 << 2
			if err := unix.Prctl(unix.PR_SET_SECUREBITS, on*secbitNoSetuidFixup, 0, 0, 0); err != nil {
				t.Error(err)
			}
		}
		for _, tc := range []tracedCall{
			{name: "setresgid to a user", do: setGIDs, typ: TraceSetgid, call: 4, sev: SevLow},
			{name: "setregid to root", do: sys(unix.SYS_SETREGID, 0, 0), typ: TraceSetgid, call: 3, sev: SevHigh},
			{name: "effective uid only", do: sys(unix.SYS_SETRESUID, keep, 1000, keep), typ: TraceSetuid, call: 2, none: true},
			{name: "effective uid back", do: sys(unix.SYS_SETRESUID, keep, 0, keep), typ: TraceSetuid, call: 2, none: true},
			{name: "setresuid to a user", do: func() { keepCaps(1); setUIDs() }, typ: TraceSetuid, call: 2, sev: SevLow},
			{name: "setreuid to root", do: sys(unix.SYS_SETREUID, keep, 0), typ: TraceSetuid, call: 1, sev: SevCritical},
			{name: "setreuid of a root process", do: sys(unix.SYS_SETREUID, 0, 0), typ: TraceSetuid, call: 1, sev: SevLow},
			{name: "setresuid to root", do: func() { setUIDs(); drainEvents(events); sys(unix.SYS_SETRESUID, 0, 0, 0)() }, typ: TraceSetuid, call: 2, sev: SevCritical},
			{name: "setregid without the capability", do: func() { setGIDs(); keepCaps(0); setUIDs(); sys(unix.SYS_SETREGID, keep, 0)() }, typ: TraceSetgid, call: 3, none: true},
			{name: "setreuid without the capability", do: sys(unix.SYS_SETREUID, keep, 0), typ: TraceSetuid, call: 1, none: true},
			{name: "fchmod set-ID as a user", do: sys(unix.SYS_FCHMOD, uintptr(fd), 0o4755), typ: TraceChmod, call: 12, sev: SevHigh, path: file},
		} {
			if err := matchCall(events, tc); err != "" {
				t.Errorf("%s: %s", tc.name, err)
			}
		}
	}()
	<-done
}

// A kernel function that is missing, and one the kernel has but refuses to probe,
// are not the same.
func TestKernelAttachFunction(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("attaching a kprobe needs root")
	}
	prog := traceObjectCollection(t).Programs["trace_inet_accept"]
	if _, err := attachFunction(traceProbe{name: "wafio_no_such_function"}, prog); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing function: %v", err)
	}
	if _, err := attachFunction(traceProbe{name: "do_syscall_64"}, prog); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused function: %v", err)
	}
}

// A kernel rule acts on the call its event type stood for when it was made, and on
// no other: not to alert and not to kill.
func TestKernelRulesKeepTheirScope(t *testing.T) {
	coll, events := attachedTrace(t)
	dir := t.TempDir()
	setRule := func(action uint32) {
		if err := coll.Maps["trace_enforce_map"].Put(TraceRename, TraceEnforceRuleBPF{Enabled: 1, Action: action, PolicyID: 7}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setRule(ActionAlert)
	drainEvents(events)
	if err := errors.Join(os.Link(filepath.Join(dir, "a"), filepath.Join(dir, "link")), os.Rename(filepath.Join(dir, "a"), filepath.Join(dir, "a2"))); err != nil {
		t.Fatal(err)
	}
	actions := map[uint32]uint32{}
	for _, e := range processEvents(events, os.Getpid()) {
		if e.EventType == TraceRename {
			actions[e.call()] = e.Action
		}
	}
	if want := map[uint32]uint32{0: ActionAlert, traceCallLink: ActionMonitor}; !maps.Equal(actions, want) {
		t.Errorf("action by call %v, want %v", actions, want)
	}

	setRule(ActionKill)
	for _, tc := range []struct {
		do   string
		dies bool
	}{{"link", false}, {"rename", true}} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTraceExecHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), execHelperEnv+"="+tc.do+" "+filepath.Join(dir, "b"))
		if err := cmd.Run(); (err != nil) != tc.dies {
			t.Errorf("a process that calls %s under a Kill rule: %v", tc.do, err)
		}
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

// TestTraceExecHelper is the child of the tests above: a thread that does not lead
// the process runs a program from untouched pages.
func TestTraceExecHelper(t *testing.T) {
	dir := os.Getenv(execHelperEnv)
	if dir == "" {
		t.Skip("runs as the child of the tests above")
	}
	switch do, file, _ := strings.Cut(dir, " "); do {
	case "wait":
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	case "link":
		if err := os.Link(file, file+".link"); err != nil {
			t.Fatal(err)
		}
		return
	case "rename":
		if err := os.Rename(file, file+".new"); err != nil {
			t.Fatal(err)
		}
		return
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
	matched, others := 0, 0
	for _, e := range processEvents(events, os.Getpid()) {
		if e.EventType != tc.typ || e.call() != tc.call {
			continue
		}
		te := e.ToTraceEvent(0)
		if (tc.sev == 0 || te.Severity == tc.sev) && (tc.path == "" || te.Filename == tc.path) && (tc.args == "" || te.Args == tc.args) {
			matched++
		} else {
			others++
		}
		seen.WriteString("\n  " + te.SeverityName + " " + te.Filename + " | " + te.Args + " | " + te.Description)
	}
	switch {
	case tc.none && matched+others > 0:
		return "ordinary use is recorded:" + seen.String()
	case !tc.none && matched != 1:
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

// onStdin makes fd the standard input for a moment.
func onStdin(t *testing.T, fd int) func() {
	return func() {
		saved, err := unix.Dup(0)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _ = unix.Syscall(unix.SYS_DUP2, uintptr(fd), 0, 0)
		_, _, _ = unix.Syscall(unix.SYS_DUP2, uintptr(saved), 0, 0)
		_ = unix.Close(saved)
	}
}

func mapPage(prot, flags int) func() {
	return func() {
		if p, err := unix.Mmap(-1, 0, 4096, prot, flags); err == nil {
			_ = unix.Munmap(p)
		}
	}
}
