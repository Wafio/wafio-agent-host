//go:build linux && amd64

package ebpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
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
	read bool   // every string was read at the entry of the call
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
	t.Chdir(other) // and back at the end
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
	const mptcp = 262 // IPPROTO_MPTCP, which a kernel may lack
	paths, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, mptcp)
	if err == nil {
		t.Cleanup(func() { _ = unix.Close(paths) })
		err = unix.Listen(paths, 1)
	}
	if err != nil {
		t.Logf("no MPTCP: %v", err)
	}
	multipath := mptcp
	if err != nil {
		multipath = 0
	}
	bound, err = unix.Getsockname(listener)
	if err != nil {
		t.Fatal(err)
	}
	there := &unix.SockaddrInet4{Port: bound.(*unix.SockaddrInet4).Port, Addr: to.Addr}
	// The second message of a sendmmsg names an address, the first does not.
	payload, sa := [1]byte{1}, unix.RawSockaddrInet4{Family: unix.AF_INET, Port: bits.ReverseBytes16(uint16(to.Port)), Addr: to.Addr}
	sa6 := unix.RawSockaddrInet6{Family: unix.AF_INET6, Port: sa.Port, Addr: to6.Addr}
	iov := unix.Iovec{Base: &payload[0], Len: 1}
	messages := [2]struct {
		hdr unix.Msghdr
		len uint64
	}{{hdr: unix.Msghdr{Iov: &iov, Iovlen: 1}}, {hdr: unix.Msghdr{Iov: &iov, Iovlen: 1, Name: (*byte)(unsafe.Pointer(&sa)), Namelen: unix.SizeofSockaddrInet4}}}
	child := exec.Command(testBinary(t), "-test.run=^TestTraceExecHelper$", "-test.count=1")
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
	long, longer := "/tmp/"+strings.Repeat("a/", 150)+"end", "/tmp/"+strings.Repeat("a/", 400)+"end"
	even := "/tmp/" + strings.Repeat("a/", 251) + "end" // twice the 255 bytes that an event holds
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
		{name: "rt_sigqueueinfo", do: func() { _, _, _ = unix.Syscall(unix.SYS_RT_SIGQUEUEINFO, pid, cont, uintptr(unsafe.Pointer(&siginfo))) }, typ: TraceKill, call: 15},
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
		{name: "accept4 on an MPTCP socket is not an accept too", do: sys(unix.SYS_ACCEPT4, uintptr(paths)), typ: TraceAccept, call: 18, none: true},
		{name: "accept on a unix socket", do: sys(unix.SYS_ACCEPT, uintptr(local)), typ: TraceAccept, call: 18, none: true},
		{name: "sendmsg with an address", do: func() { _ = unix.Sendmsg(udp, []byte{1}, nil, to, 0) }, typ: TraceSendto, call: 17},
		{name: "sendmsg on a connected socket", do: func() { _ = unix.Sendmsg(connected, []byte{1}, nil, nil, 0) }, typ: TraceSendto, call: 17, none: true},
		{name: "write on a connected socket", do: func() { _, _ = unix.Write(connected, []byte{1}) }, typ: TraceSendto, call: 17, none: true},
		{name: "sendmmsg with an address in its second message", do: func() {
			_, _, _ = unix.Syscall6(unix.SYS_SENDMMSG, uintptr(connected), uintptr(unsafe.Pointer(&messages[0])), 2, 0, 0, 0)
		}, typ: TraceSendto, call: 17},
		{name: "sendmsg over IPv6", do: func() { _ = unix.Sendmsg(udp6, []byte{1}, nil, to6, 0) }, typ: TraceSendto, call: 17},
		{name: "sendmsg to an IPv4 address on an IPv6 socket", do: func() { _ = unix.Sendmsg(udp6, []byte{1}, nil, mapped, 0) }, typ: TraceSendto, call: 17},
		{name: "sendmsg on a raw socket", do: func() { _ = unix.Sendmsg(raw, []byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0}, nil, to, 0) }, typ: TraceSendto, call: 17},
		{name: "sendto", do: func() { _ = unix.Sendto(udp, []byte{1}, 0, to) }, typ: TraceSendto},
		{name: "sendto is not a sendmsg too", do: func() { _ = unix.Sendto(udp, []byte{1}, 0, to) }, typ: TraceSendto, call: 17, none: true},
		{name: "sendto over IPv6 is not a sendmsg too", do: func() { _ = unix.Sendto(udp6, []byte{1}, 0, to6) }, typ: TraceSendto, call: 17, none: true},
		{name: "sendto to an IPv4 address on an IPv6 socket is not a sendmsg too", do: func() { _ = unix.Sendto(udp6, []byte{1}, 0, mapped) }, typ: TraceSendto, call: 17, none: true},
		{name: "sendto on a raw socket is not a sendmsg too", do: func() { _ = unix.Sendto(raw, []byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0}, 0, to) }, typ: TraceSendto, call: 17, none: true},
		{name: "connect", do: func() { _ = unix.Connect(tcp, to) }, typ: TraceConnect},
		{name: "connect is not a send that connects", do: func() { _ = unix.Connect(socket(unix.AF_INET, unix.SOCK_STREAM, 0), to) }, typ: TraceConnect, call: 21, none: true},
		{name: "connect is recorded once", do: func() { _ = unix.Connect(socket(unix.AF_INET, unix.SOCK_STREAM, 0), to) }, typ: TraceConnect, call: 24, none: true},
		{name: "connect over IPv6 is recorded once", do: func() { _ = unix.Connect(socket(unix.AF_INET6, unix.SOCK_STREAM, 0), to6) }, typ: TraceConnect, call: 24, none: true},
		{name: "connect of an IPv6 socket to an IPv4 address is recorded once", do: func() { _ = unix.Connect(socket(unix.AF_INET6, unix.SOCK_STREAM, 0), mapped) }, typ: TraceConnect, call: 24, none: true},
		{name: "connect to an address on an untouched page", do: sys(unix.SYS_CONNECT, uintptr(socket(unix.AF_INET, unix.SOCK_DGRAM, 0)), page("connect", string(unsafe.Slice((*byte)(unsafe.Pointer(&sa)), unix.SizeofSockaddrInet4))), unix.SizeofSockaddrInet4), typ: TraceConnect, call: 24},
		{name: "connect to an IPv6 address on an untouched page", do: sys(unix.SYS_CONNECT, uintptr(socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)), page("connect6", string(unsafe.Slice((*byte)(unsafe.Pointer(&sa6)), unix.SizeofSockaddrInet6))), unix.SizeofSockaddrInet6), typ: TraceConnect, call: 24},
		{name: "connect with half an address, which the kernel refuses", do: sys(unix.SYS_CONNECT, uintptr(tcp), uintptr(unsafe.Pointer(&sa)), 4), typ: TraceConnect, call: 24, none: true},
		{name: "connect with half an IPv6 address", do: sys(unix.SYS_CONNECT, uintptr(udp6), uintptr(unsafe.Pointer(&sa6)), 8), typ: TraceConnect, call: 24, none: true},
		{name: "connect through io_uring", do: func() {
			_ = uringCall(uringConnect, false, socket(unix.AF_INET, unix.SOCK_STREAM, 0), unsafe.Pointer(&sa), unix.SizeofSockaddrInet4)
		}, typ: TraceConnect, call: 24},
		{name: "connect through io_uring beside a mark of a connect", do: func() {
			// What two threads that share a slot of the map can leave there.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			tid := unix.Gettid()
			mark := [5]uint64{uint64(os.Getpid())<<32 | uint64(tid), unix.SYS_CONNECT}
			if err := coll.Maps["trace_called"].Put(uint32(tid)%4096, mark); err != nil {
				t.Fatal(err)
			}
			_ = uringCall(uringConnect, false, socket(unix.AF_INET, unix.SOCK_STREAM, 0), unsafe.Pointer(&sa), unix.SizeofSockaddrInet4)
		}, typ: TraceConnect, call: 24},
		{name: "connect of MPTCP through io_uring", do: func() {
			_ = uringCall(uringConnect, false, socket(unix.AF_INET, unix.SOCK_STREAM, multipath), unsafe.Pointer(&sa), unix.SizeofSockaddrInet4)
		}, typ: TraceConnect, call: 24},
		{name: "connect of UDP through io_uring", do: func() {
			_ = uringCall(uringConnect, false, socket(unix.AF_INET, unix.SOCK_DGRAM, 0), unsafe.Pointer(&sa), unix.SizeofSockaddrInet4)
		}, typ: TraceConnect, call: 24},
		{name: "connect of UDP in a worker of io_uring", do: func() {
			_ = uringCall(uringConnect, true, socket(unix.AF_INET, unix.SOCK_DGRAM, 0), unsafe.Pointer(&sa), unix.SizeofSockaddrInet4)
		}, typ: TraceConnect, call: 24},
		{name: "connect of UDP is recorded once", do: func() { _ = unix.Connect(socket(unix.AF_INET, unix.SOCK_DGRAM, 0), to) }, typ: TraceConnect, call: 24, none: true},
		{name: "connect in a worker of io_uring", do: func() {
			_ = uringCall(uringConnect, true, socket(unix.AF_INET, unix.SOCK_STREAM, 0), unsafe.Pointer(&sa), unix.SizeofSockaddrInet4)
		}, typ: TraceConnect, call: 24},
		{name: "connect through io_uring at the end of a connect", do: func() {
			// The poll of the listening socket is over, and its successor starts, when the
			// connection of this thread arrives there.
			_, wait, err := uringSubmit(uringRequest{op: uringPollAdd, flags: uringLink, fd: listener, poll: unix.POLLIN},
				uringRequest{op: uringConnect, fd: socket(unix.AF_INET, unix.SOCK_STREAM, 0), addr: unsafe.Pointer(&sa), off: unix.SizeofSockaddrInet4})
			if err != nil {
				t.Fatal(err)
			}
			_ = unix.Connect(socket(unix.AF_INET, unix.SOCK_STREAM, 0), there)
			_ = wait()
		}, typ: TraceConnect, call: 24},
		{name: "connect through io_uring that has to wait", do: func() {
			// The queue of the listening socket is full. After a second the kernel asks
			// again, and io_uring passes the security modules again for the result.
			full, waits := socket(unix.AF_INET, unix.SOCK_STREAM, 0), socket(unix.AF_INET, unix.SOCK_STREAM, 0)
			if err := errors.Join(unix.Bind(full, &unix.SockaddrInet4{Addr: to.Addr}), unix.Listen(full, 0), unix.SetNonblock(waits, false)); err != nil {
				t.Fatal(err)
			}
			at, err := unix.Getsockname(full)
			if err != nil {
				t.Fatal(err)
			}
			_ = unix.Connect(socket(unix.AF_INET, unix.SOCK_STREAM, 0), at)
			busy := sa
			busy.Port = bits.ReverseBytes16(uint16(at.(*unix.SockaddrInet4).Port))
			_, wait, err := uringSubmit(uringRequest{op: uringConnect, fd: waits, addr: unsafe.Pointer(&busy), off: unix.SizeofSockaddrInet4})
			if err != nil {
				t.Fatal(err)
			}
			first, _, err := unix.Accept(full)
			if err := errors.Join(err, unix.Close(first), wait()); err != nil {
				t.Errorf("connect that waits: %v", err)
			}
		}, typ: TraceConnect, call: 24},
		{name: "sendto that connects", do: func() { _ = unix.Sendto(socket(unix.AF_INET, unix.SOCK_STREAM, 0), []byte{1}, unix.MSG_FASTOPEN, to) }, typ: TraceConnect, call: 21},
		{name: "sendmsg that connects", do: func() {
			_ = unix.Sendmsg(socket(unix.AF_INET, unix.SOCK_STREAM, 0), []byte{1}, nil, to, unix.MSG_FASTOPEN)
		}, typ: TraceConnect, call: 21},

		{name: "relative open", do: in(sys(unix.SYS_OPENAT, uintptr(cwd), str("no-such-file"), 0)), typ: TraceOpen, path: dir + "/no-such-file"},
		{name: "open of a 308 byte path", do: sys(unix.SYS_OPENAT, uintptr(cwd), str(long), 0), typ: TraceOpen, path: long},
		{name: "open of an 808 byte path", do: sys(unix.SYS_OPENAT, uintptr(cwd), str(longer), 0), typ: TraceOpen, path: filepath.Clean(longer[:255] + "/[...]/" + longer[len(longer)-255:])},

		{name: "unlink of an empty path", do: sys(unix.SYS_UNLINK, str("")), typ: TraceUnlink, sev: SevLow, read: true},
		{name: "rename of empty paths", do: sys(unix.SYS_RENAME, str(""), str("")), typ: TraceRename, sev: SevLow, read: true},
		{name: "execveat of a descriptor", do: sys(unix.SYS_EXECVEAT, uintptr(fd), str(""), 0, 0, unix.AT_EMPTY_PATH), typ: TraceExecveat, read: true},
		{name: "finit_module without options", do: sys(unix.SYS_FINIT_MODULE, ^uintptr(0), str(""), 0), typ: TraceModuleLoad, read: true},
		{name: "memfd without a name", do: sys(unix.SYS_MEMFD_CREATE, str(""), ^uintptr(0)), typ: TraceMemfd, read: true},
		{name: "open of a 510 byte path", do: sys(unix.SYS_OPENAT, uintptr(cwd), str(even), 0), typ: TraceOpen, path: even},

		{name: "unlink of a path on an untouched page", do: sys(unix.SYS_UNLINK, page("unlink", "/no-such-file")), typ: TraceUnlink, sev: SevLow, path: "/no-such-file"},
		{name: "rename of paths on untouched pages", do: sys(unix.SYS_RENAMEAT2, uintptr(cwd), page("old", "/no-old"), uintptr(cwd), page("new", "/no-new"), 0), typ: TraceRename, sev: SevLow, path: "/no-old", args: "/no-new"},
		{name: "chmod of a path on an untouched page", do: sys(unix.SYS_CHMOD, page("chmod", "/no-such-file"), 0o644), typ: TraceChmod, sev: SevLow, path: "/no-such-file"},
		{name: "execve of paths on untouched pages", do: sys(unix.SYS_EXECVE, page("exec", "/no-such-file"), 0, 0), typ: TraceExecve, path: "/no-such-file"},
	} {
		t.Run(tc.name, func(t *testing.T) { checkCall(t, events, tc) })
	}

	t.Run("connect of UDP by the agent itself", func(t *testing.T) {
		config := coll.Maps["trace_config_map"]
		if err := config.Put(uint32(0), [8]uint32{1, ^uint32(0), 0, 1, uint32(os.Getpid())}); err != nil {
			t.Fatal(err)
		}
		checkCall(t, events, tracedCall{do: func() { _ = unix.Connect(socket(unix.AF_INET, unix.SOCK_DGRAM, 0), to) }, typ: TraceConnect, call: 24, none: true})
		if err := config.Put(uint32(0), [8]uint32{1, ^uint32(0)}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("sends of a busy server", func(t *testing.T) {
		const sends, perSecond = 500, 32 // TRACE_SENDMSG_PER_SEC
		time.Sleep(time.Second)          // the second that the sends above opened is over
		drainEvents(events)
		start := time.Now()
		for range sends {
			_ = unix.Sendmsg(udp, []byte{1}, nil, to, 0)
		}
		most := perSecond * (1 + int(time.Since(start)/time.Second))
		recorded := 0
		for _, e := range processEvents(events, os.Getpid()) {
			if e.EventType == TraceSendto && e.call() == 17 {
				recorded++
			}
		}
		if recorded < perSecond || recorded > most {
			t.Errorf("%d of %d sends recorded, want %d to %d", recorded, sends, perSecond, most)
		}
	})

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
			{name: "effective group 0 of a root process", do: sys(unix.SYS_SETRESGID, keep, 0, keep), typ: TraceSetgid, call: 4, none: true},
			{name: "group 0 of a root process", do: func() { setGIDs(); sys(unix.SYS_SETREGID, 0, 0)() }, typ: TraceSetgid, call: 3, sev: SevLow},
			{name: "effective uid only", do: sys(unix.SYS_SETRESUID, keep, 1000, keep), typ: TraceSetuid, call: 2, none: true},
			{name: "effective uid back", do: sys(unix.SYS_SETRESUID, keep, 0, keep), typ: TraceSetuid, call: 2, none: true},
			{name: "setresuid to a user", do: func() { keepCaps(1); setUIDs() }, typ: TraceSetuid, call: 2, sev: SevLow},
			{name: "setregid to root", do: func() { setGIDs(); sys(unix.SYS_SETREGID, 0, 0)() }, typ: TraceSetgid, call: 3, sev: SevHigh},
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

// A set-user-ID program that gives a terminal to root leaves events of severity low,
// by whichever call. Any other file is not a terminal, however its path starts.
func TestKernelTraceTerminalOwner(t *testing.T) {
	_, events := attachedTrace(t)
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(master) }()
	number, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
	if err := errors.Join(err, unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0)); err != nil {
		t.Fatal(err)
	}
	pts := "/dev/pts/" + strconv.Itoa(number)
	terminal, err := unix.Open(pts, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(terminal) }()
	dir := t.TempDir()
	file, link := filepath.Join(dir, "f"), filepath.Join(dir, "link")
	if err := errors.Join(os.WriteFile(file, nil, 0o600), os.Chown(file, 1000, 1000), os.Symlink(file, link)); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(file, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // the ids of one thread, which ends with its goroutine
		if _, _, errno := unix.RawSyscall(unix.SYS_SETRESUID, 1000, 0, 0); errno != 0 {
			t.Error(errno)
			return
		}
		byPath := func(nr uintptr, path string) func() {
			b, err := unix.BytePtrFromString(path)
			if err != nil {
				t.Error(err)
			}
			if nr == unix.SYS_FCHOWNAT {
				return func() {
					_, _, _ = unix.Syscall6(nr, ^uintptr(99) /* AT_FDCWD */, uintptr(unsafe.Pointer(b)), 0, 0, 0, 0)
				}
			}
			return func() { _, _, _ = unix.Syscall(nr, uintptr(unsafe.Pointer(b)), 0, 0) }
		}
		for _, tc := range []tracedCall{
			{name: "chown", do: byPath(unix.SYS_CHOWN, pts), call: 9, sev: SevLow, path: pts},
			{name: "lchown", do: byPath(unix.SYS_LCHOWN, pts), call: 10, sev: SevLow, path: pts},
			{name: "fchownat", do: byPath(unix.SYS_FCHOWNAT, pts), sev: SevLow, path: pts},
			{name: "fchown to the user", do: func() { _ = unix.Fchown(terminal, 1000, 5) }, call: 11, sev: SevLow, path: pts},
			{name: "fchown", do: func() { _ = unix.Fchown(terminal, 0, 0) }, call: 11, sev: SevLow, path: pts},
			{name: "fchmod", do: func() { _ = unix.Fchmod(terminal, 0o4620) }, typ: TraceChmod, call: 12, sev: SevLow, path: pts},

			{name: "chown through a link", do: byPath(unix.SYS_CHOWN, link), call: 9, sev: SevHigh, path: link},
			{name: "chown of a path that leaves devpts", do: byPath(unix.SYS_CHOWN, "/dev/pts/../.."+file), call: 9, sev: SevHigh},
			{name: "lchown of a path below a terminal", do: byPath(unix.SYS_LCHOWN, pts+"/../../.."+file), call: 10, sev: SevHigh},
			{name: "fchownat of a path that leaves devpts", do: byPath(unix.SYS_FCHOWNAT, "/dev/pts/../.."+file), sev: SevHigh},
			{name: "chown of devpts", do: byPath(unix.SYS_CHOWN, "/dev/pts"), call: 9, sev: SevHigh, path: "/dev/pts"},
			{name: "fchown of a file to its user", do: func() { _ = unix.Fchown(fd, 1000, 1000) }, call: 11, sev: SevLow, path: file},
			{name: "fchown of a file", do: func() { _ = unix.Fchown(fd, 0, 0) }, call: 11, sev: SevHigh, path: file},
			{name: "fchmod of a file", do: func() { _ = unix.Fchmod(fd, 0o4755) }, typ: TraceChmod, call: 12, sev: SevHigh, path: file},
		} {
			if tc.typ == 0 {
				tc.typ = TraceChown
			}
			if err := matchCall(events, tc); err != "" {
				t.Errorf("%s: %s", tc.name, err)
			}
		}
	}()
	<-done
}

// The first 32-bit and the first x32 system call of a program are recorded: MEDIUM
// for a 64-bit program, in either code segment, LOW for a 32-bit one.
func TestKernelTraceForeignCalls(t *testing.T) {
	coll, events := attachedTrace(t)
	setTraceCtl(t, coll, traceOpenCtl{Late: 1})
	table, err := os.Open("/proc/kallsyms")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = table.Close() }()
	functions, err := kernelFunctions(table, append(ia32Syscalls(), "ia32_sys_call", "x32_sys_call"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range traceProbes {
		if call, ok := strings.CutPrefix(p.name, "sys_enter_"); ok && !p.mayBeAbsent &&
			!functions["__ia32_sys_"+call] && !functions["__ia32_compat_sys_"+call] {
			t.Errorf("%s has no 32-bit function", call)
		}
	}
	around := func(code []byte) func(uint32) []byte { return func(uint32) []byte { return aroundInt80(code) } }
	const brk, none = 45, ^uint32(0)
	for _, tc := range []struct {
		name, dispatcher string
		code             func(at uint32) []byte
		number           uint32
	}{
		{"32-bit", "ia32_sys_call", around(int80(brk)), brk},
		{"32-bit finit_module", "ia32_sys_call", around(int80(350, none)), 350},
		{"32-bit openat2", "ia32_sys_call", around(int80(437, none)), 437},
		{"32-bit setuid16", "ia32_sys_call", around(int80(23, none)), 23},
		{"32-bit from the 32-bit code segment", "ia32_sys_call", func(at uint32) []byte {
			// mov [rip+end],rsp; push 0x23; push at+16; retfq
			code := binary.LittleEndian.AppendUint32([]byte{0x48, 0x89, 0x25, 57, 0, 0, 0, 0x6a, 0x23, 0x68}, at+16)
			code = append(append(code, 0x48, 0xcb), int80(brk)...)
			// jmp 0x33:next; next: mov rsp,[rip+end]; ret
			next := uint32(len(code)) + 7
			code = append(binary.LittleEndian.AppendUint32(append(code, 0xea), at+next), 0x33, 0)
			return append(code, 0x48, 0x8b, 0x25, byte(64-next-7), 0, 0, 0, 0xc3)
		}, brk},
		// mov eax,110|x32; syscall; ret
		{"x32", "x32_sys_call", func(uint32) []byte { return []byte{0xb8, 110, 0, 0, 0x40, 0x0f, 0x05, 0xc3} }, unix.SYS_GETPPID | 1<<30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.dispatcher == "x32_sys_call" && !functions[tc.dispatcher] {
				t.Skipf("this kernel has no %s", tc.dispatcher)
			}
			_ = coll.Maps["trace_abi32_seen"].Delete(uint32(os.Getpid())) // all share the mark of the program
			run := machineCode(t, tc.code)
			drainEvents(events)
			run()
			run()
			var got []*RawTraceEvent
			for _, e := range processEvents(events, os.Getpid()) {
				if e.EventType == TracePrctl && e.call() == traceCallABI32 {
					got = append(got, e)
				}
			}
			if tc.name == "x32" && len(got) == 0 {
				t.Skip("this kernel has the x32 ABI switched off")
			}
			if len(got) != 1 || got[0].Flags != tc.number || got[0].Severity != SevMedium {
				t.Fatalf("two calls left %d events: %+v", len(got), got)
			}
			t.Log(got[0].ToTraceEvent(0).Description)
		})
	}

	t.Run("32-bit connect", func(t *testing.T) {
		// An address where nothing listens, behind the code.
		for family, addr := range map[int][]byte{
			unix.AF_INET:  {unix.AF_INET, 0, 0, 9, 127, 0, 0, 1, 15: 0},
			unix.AF_INET6: {unix.AF_INET6, 0, 0, 9, 23: 1, 27: 0},
		} {
			for _, kind := range []int{unix.SOCK_STREAM, unix.SOCK_DGRAM} {
				fd, err := unix.Socket(family, kind|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = unix.Close(fd) }()
				const at = 256
				run := machineCode(t, func(page uint32) []byte {
					code := make([]byte, at)
					copy(code, aroundInt80(int80(362, uint32(fd), page+at, uint32(len(addr)))))
					return append(code, addr...)
				})
				var got []string
				drainEvents(events)
				run()
				for _, e := range processEvents(events, os.Getpid()) {
					if e.EventType == TraceConnect {
						got = append(got, e.ToTraceEvent(0).Description)
					}
				}
				if len(got) != 1 || !strings.HasSuffix(got[0], ":9 [seen when the kernel connected]") {
					t.Errorf("family %d, type %d: %q", family, kind, got)
				}
			}
		}
	})

	t.Run("32-bit calls on files", func(t *testing.T) {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)
		below := filepath.Join(dir, "below")
		if err := os.Mkdir(below, 0o755); err != nil {
			t.Fatal(err)
		}
		dirfd, err := unix.Open(below, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unix.Close(dirfd) }()
		const at = ^uint32(99) // AT_FDCWD
		fd := uint32(dirfd)
		type memory struct {
			text func(string) uint32    // the address of a string
			list func(...uint32) uint32 // of an array of 32-bit pointers
		}
		argv := func(m memory) uint32 { return m.list(m.text("x"), m.text("one"), m.text("two")) }
		for _, tc := range []struct {
			tracedCall
			number uint32
			args   func(m memory) []uint32
		}{
			{tracedCall{name: "execve", typ: TraceExecve, sev: SevLow, path: "/no-such-file", args: "one two"}, 11,
				func(m memory) []uint32 { return []uint32{m.text("/no-such-file"), argv(m)} }},
			{tracedCall{name: "execveat", typ: TraceExecveat, sev: SevLow, path: "/no-such-file", args: "one two"}, 358,
				func(m memory) []uint32 { return []uint32{at, m.text("/no-such-file"), argv(m), 0, 0} }},
			{tracedCall{name: "unlink", typ: TraceUnlink, sev: SevLow, path: dir + "/no-such-file"}, 10,
				func(m memory) []uint32 { return []uint32{m.text("no-such-file")} }},
			{tracedCall{name: "unlinkat", typ: TraceUnlink, sev: SevLow, path: below + "/no-such-file"}, 301,
				func(m memory) []uint32 { return []uint32{fd, m.text("no-such-file"), 0} }},
			{tracedCall{name: "rename", typ: TraceRename, sev: SevLow, path: dir + "/old", args: "/new"}, 38,
				func(m memory) []uint32 { return []uint32{m.text("old"), m.text("/new")} }},
			{tracedCall{name: "renameat", typ: TraceRename, sev: SevLow, path: "/old", args: below + "/new"}, 302,
				func(m memory) []uint32 { return []uint32{at, m.text("/old"), fd, m.text("new")} }},
			{tracedCall{name: "renameat2", typ: TraceRename, sev: SevLow, path: "/old", args: "/new"}, 353,
				func(m memory) []uint32 { return []uint32{at, m.text("/old"), at, m.text("/new"), 0} }},
			{tracedCall{name: "path not in memory", typ: TraceUnlink, sev: SevLow}, 10,
				func(memory) []uint32 { return []uint32{4096} }},
			{tracedCall{name: "brk is no such call", typ: TraceUnlink, none: true}, brk,
				func(memory) []uint32 { return []uint32{0} }},
		} {
			tc.call = 25
			tc.do = machineCode(t, func(page uint32) []byte {
				code := make([]byte, 256)
				m := memory{func(s string) uint32 {
					code = append(append(code, s...), 0)
					return page + uint32(len(code)-len(s)-1)
				}, func(addrs ...uint32) uint32 {
					first := page + uint32(len(code))
					for _, a := range append(addrs, 0) {
						code = binary.LittleEndian.AppendUint32(code, a)
					}
					return first
				}}
				call := int80(tc.number, tc.args(m)...)
				// bts rbx,40; bts rcx,40: the kernel takes the lower half of a register.
				copy(code, aroundInt80(slices.Insert(call, len(call)-2, 0x48, 0x0f, 0xba, 0xeb, 40, 0x48, 0x0f, 0xba, 0xe9, 40)))
				return code
			})
			if msg := matchCall(events, tc.tracedCall); msg != "" {
				t.Errorf("%s: %s", tc.name, msg)
			}
		}
	})

	t.Run("32-bit program", func(t *testing.T) {
		const at, headers = 0x08048000, 52 + 32
		program32 := func(addr uint32) []byte {
			code := append(int80(brk), int80(359, unix.AF_INET, unix.SOCK_DGRAM)...) // brk, socket
			code = append(code, 0x89, 0xc3)                                          // mov ebx,eax
			code = append(code, int80(362, 0, addr, 16)[5:]...)                      // connect, with that ebx
			return append(code, int80(1)...)                                         // exit
		}
		code := program32(at + headers + uint32(len(program32(0))))
		code = append(code, unix.AF_INET, 0, 0, 9, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
		size := uint32(headers + len(code))
		var file bytes.Buffer
		if err := errors.Join(
			binary.Write(&file, binary.LittleEndian, elf.Header32{
				Ident: [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS32), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
				Type:  uint16(elf.ET_EXEC), Machine: uint16(elf.EM_386), Version: uint32(elf.EV_CURRENT),
				Entry: at + headers, Phoff: 52, Ehsize: 52, Phentsize: 32, Phnum: 1,
			}),
			binary.Write(&file, binary.LittleEndian, elf.Prog32{
				Type: uint32(elf.PT_LOAD), Vaddr: at, Paddr: at, Filesz: size, Memsz: size, Flags: uint32(elf.PF_R | elf.PF_X), Align: 4096,
			}),
			binary.Write(&file, binary.LittleEndian, code)); err != nil {
			t.Fatal(err)
		}
		program := filepath.Join(t.TempDir(), "program")
		if err := os.WriteFile(program, file.Bytes(), 0o755); err != nil {
			t.Fatal(err)
		}
		drainEvents(events)
		cmd := exec.Command(program)
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		var got []*RawTraceEvent
		var connects []string
		for _, e := range processEvents(events, cmd.Process.Pid) {
			if e.EventType == TracePrctl && e.call() == traceCallABI32 {
				got = append(got, e)
			}
			if e.EventType == TraceConnect {
				connects = append(connects, e.ToTraceEvent(0).Description)
			}
		}
		if len(got) != 1 || got[0].Flags != brk || got[0].Severity != SevLow {
			t.Fatalf("a 32-bit program left %d events: %+v", len(got), got)
		}
		if len(connects) != 1 || !strings.HasSuffix(connects[0], "127.0.0.1:9 [seen when the kernel connected]") {
			t.Errorf("the connect of a 32-bit program left %q", connects)
		}
	})
}

// int80 is the code of a 32-bit system call, the arguments that are not given 0.
func int80(number uint32, args ...uint32) []byte {
	args = append(args, make([]uint32, 5-len(args))...)
	var code []byte
	for i, mov := range []byte{0xbb, 0xb9, 0xba, 0xbe, 0xbf} { // mov ebx, ecx, edx, esi and edi
		code = binary.LittleEndian.AppendUint32(append(code, mov), args[i])
	}
	return append(binary.LittleEndian.AppendUint32(append(code, 0xb8), number), 0xcd, 0x80) // mov eax; int 0x80
}

// aroundInt80 is a function around such code: push rbx; code; pop rbx; ret.
func aroundInt80(code []byte) []byte { return slices.Concat([]byte{0x53}, code, []byte{0x5b, 0xc3}) }

// machineCode is a function of the code that write gives for its address, on a page below
// 4 GiB.
func machineCode(t *testing.T, write func(at uint32) []byte) func() {
	t.Helper()
	code, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC, unix.MAP_PRIVATE|unix.MAP_ANON|unix.MAP_32BIT)
	if err != nil {
		t.Fatal(err)
	}
	pc := uintptr(unsafe.Pointer(&code[0]))
	copy(code, write(uint32(pc)))
	fn := &pc
	return *(*func())(unsafe.Pointer(&fn))
}

// Root of a user namespace below the host's is an ordinary user of the host: what it
// does to its own files and ids is LOW, and an owner or id that stays the same is no
// change.
func TestKernelTraceUserNamespace(t *testing.T) {
	_, events := attachedTrace(t)
	const root = 100000
	dir, err := os.MkdirTemp("", "userns") // not t.TempDir: that one is closed to other users
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chown(dir, root, root); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(testBinary(t), "-test.run=^TestTraceExecHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), execHelperEnv+"=userns "+filepath.Join(dir, "f"))
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: root, Size: 1000}}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER, UidMappings: ids, GidMappings: ids, GidMappingsEnableSetgroups: true,
		Credential: &syscall.Credential{},
	}
	drainEvents(events)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v %s", err, out)
	}
	calls := map[uint32]int{}
	for _, e := range processEvents(events, cmd.Process.Pid) {
		if e.EventType != TraceChown && e.EventType != TraceChmod && e.EventType != TraceSetuid && e.EventType != TraceSetgid || e.call() == 0 {
			continue
		}
		calls[e.call()]++
		if te := e.ToTraceEvent(0); te.Severity > SevLow {
			t.Errorf("%s: %s", te.SeverityName, te.Description)
		}
	}
	if want := map[uint32]int{10: 1, 11: 2, 12: 1, 2: 1, 4: 1}; !maps.Equal(calls, want) {
		t.Errorf("events by call %v, want %v", calls, want)
	}
}

// Root of a user namespace that unpacks a package gets LOW for the IDs it sets to root,
// its own and a file's. Policies see what the calls have on the host, and host root, also
// as root of a namespace, gets that.
func TestKernelTraceUserNamespacePackage(t *testing.T) {
	pkg := os.Getenv("WAFIO_TEST_PACKAGE")
	if pkg == "" {
		t.Skip("WAFIO_TEST_PACKAGE names no package: the kernel lab sets it")
	}
	_, events := attachedTrace(t)
	tm := &TraceManager{policyEngine: NewPolicyEngine()}

	const cgroup = "/sys/fs/cgroup/wafio-itest-userns"
	if err := os.Mkdir(cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(cgroup) })
	cgroupFD, err := unix.Open(cgroup, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(cgroupFD) })
	var st unix.Stat_t
	if err := unix.Fstat(cgroupFD, &st); err != nil {
		t.Fatal(err)
	}

	// $0 is the package, $1 the directory. After the unpack, what a package script does:
	// give files to root, set a set-ID bit, start a program as root, mount.
	const script = `/bin/tar -xpzf "$0" -C "$1" && /bin/chown -R 0:0 "$1" && chmod 4755 "$1/bin/mount" &&
		/bin/chroot --userspec=+0:+0 / /bin/true && mount -t tmpfs none "$1/usr"`
	self, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		root  int // the host ID of the namespace's root, -1 without a namespace
		lower bool
	}{
		{"host root", -1, false},
		{"root of a user namespace", 100000, true},
		{"root of a namespace with host root", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "package") // not t.TempDir: that one is closed to other users
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			cmd := exec.Command("sh", "-c", script, pkg, dir)
			cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgroupFD, Cloneflags: syscall.CLONE_NEWNS}
			if tc.root >= 0 {
				if err := os.Chown(dir, tc.root, tc.root); err != nil {
					t.Fatal(err)
				}
				ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: tc.root, Size: 65536}}
				cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
				cmd.SysProcAttr.UidMappings, cmd.SysProcAttr.GidMappings = ids, ids
				cmd.SysProcAttr.GidMappingsEnableSetgroups = true
				cmd.SysProcAttr.Credential = &syscall.Credential{}
			}
			// By event name, the highest severity over LOW: for policies and as reported.
			over, reported := map[string]uint32{}, map[string]uint32{}
			for _, sample := range ringSamples(t, events, cmd) {
				r, err := ParseRawTraceEvent(sample)
				if err != nil || r.CgroupID != st.Ino {
					continue
				}
				evt, err := decodeTraceRecord(sample, 0, "t")
				if err != nil {
					t.Fatal(err)
				}
				if evt.Comm == strings.TrimSpace(string(self)) {
					continue // the start of the shell by this test
				}
				host := evt.Severity
				var got recordedEffects
				tm.applyStored(sample, &evt, got.effects())
				if host > SevLow {
					over[evt.EventName] = max(over[evt.EventName], host)
				}
				if evt.Severity > SevLow {
					reported[evt.EventName] = max(reported[evt.EventName], evt.Severity)
				}
				if !tc.lower && (evt.Severity != host || r.ProcFlags&traceEvtNoHostRight != 0) {
					t.Errorf("%s reported %d, has %d on the host, marks %#x: %s", evt.EventName, evt.Severity, host, r.ProcFlags, evt.Description)
				}
			}
			// Host root asks for the IDs it has, which is no change.
			want := map[string]uint32{"chown": SevHigh, "chmod": SevHigh, "mount": SevHigh}
			wantReported := want
			if tc.lower {
				want = map[string]uint32{"chown": SevHigh, "chmod": SevHigh, "mount": SevHigh, "setuid": SevCritical, "setgid": SevHigh}
				wantReported = map[string]uint32{"chmod": SevHigh, "mount": SevHigh}
			}
			if !maps.Equal(over, want) || !maps.Equal(reported, wantReported) {
				t.Errorf("over LOW for policies %v, want %v; reported %v, want %v", over, want, reported, wantReported)
			}
		})
	}
}

// In a user namespace a chown to root is reported LOW, and a set-ID bit that a file of
// host root gains after it HIGH, by chmod and by fchmod. On the files of the namespace's
// root, also through overlayfs over an idmapped lower layer, fchmod is LOW.
func TestKernelTraceUserNamespaceSetID(t *testing.T) {
	images := os.Getenv("WAFIO_TEST_IMAGE_DIR")
	if images == "" {
		t.Skip("WAFIO_TEST_IMAGE_DIR names no ext4 directory: the kernel lab sets it")
	}
	_, events := attachedTrace(t)
	tm := &TraceManager{policyEngine: NewPolicyEngine()}

	const root = 100000
	ids := []syscall.SysProcIDMap{{ContainerID: 0, HostID: root, Size: 65536}}
	inNamespace := func(cmd *exec.Cmd) *exec.Cmd {
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER, UidMappings: ids, GidMappings: ids,
			GidMappingsEnableSetgroups: true, Credential: &syscall.Credential{}}
		return cmd
	}
	// check runs the helper call on file as root of a user namespace and compares the
	// reported events.
	check := func(call, file string, want ...string) {
		t.Helper()
		cmd := inNamespace(exec.Command(testBinary(t), "-test.run=^TestTraceExecHelper$", "-test.count=1"))
		cmd.Env = append(os.Environ(), execHelperEnv+"="+call+" "+file)
		var got []string
		for _, sample := range ringSamples(t, events, cmd) {
			r, err := ParseRawTraceEvent(sample)
			if err != nil || int(r.PID) != cmd.Process.Pid || r.EventType != TraceChown && r.EventType != TraceChmod {
				continue
			}
			evt, err := decodeTraceRecord(sample, 0, "t")
			if err != nil {
				t.Fatal(err)
			}
			var effects recordedEffects
			tm.applyStored(sample, &evt, effects.effects())
			got = append(got, evt.EventName+" "+evt.SeverityName)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s %s: events %v, want %v", call, file, got, want)
		}
	}

	base, err := os.MkdirTemp(images, "userns")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	// data and lower hold files of host root, own, upper and work are the namespace root's.
	path := func(name string) string { return filepath.Join(base, name) }
	for _, name := range []string{"", "data", "view", "own", "lower", "upper", "work", "mapped", "merged"} {
		if err := errors.Join(os.MkdirAll(path(name), 0o755), os.Chmod(path(name), 0o755)); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"data/f", "data/g", "own/f", "own/g", "lower/g"} {
		if err := os.WriteFile(path(name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"own", "own/f", "own/g", "upper", "work"} {
		if err := os.Chown(path(name), root, root); err != nil {
			t.Fatal(err)
		}
	}
	mappedRoot := func(file string) {
		t.Helper()
		var st unix.Stat_t
		if err := unix.Stat(file, &st); err != nil || st.Uid != root {
			t.Fatalf("%s: uid %d through the idmapped mount: %v", file, st.Uid, err)
		}
	}

	check("fsetid", path("own/g"), "chmod low", "chmod low")
	if !idmapped(t, path("data"), path("view"), inNamespace(exec.Command("sleep", "60"))) {
		t.Log("no mount_setattr: without an idmapped mount")
		check("setid", path("own/f"), "chown low", "chmod high")
		return
	}
	mappedRoot(path("view/g"))
	check("setid", path("view/f"), "chown low", "chmod high")
	check("fsetid", path("view/g"), "chmod high", "chmod high")

	// An image layer behind an idmapped mount under a writable layer of the namespace's
	// root, as a container engine stacks them.
	if !idmapped(t, path("lower"), path("mapped"), inNamespace(exec.Command("sleep", "60"))) {
		t.Fatal("mount_setattr went away")
	}
	err = unix.Mount("overlay", path("merged"), "overlay", 0,
		"lowerdir="+path("mapped")+",upperdir="+path("upper")+",workdir="+path("work"))
	if errors.Is(err, unix.EINVAL) {
		t.Log("overlayfs takes no idmapped layers here (before 5.19)")
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(path("merged"), unix.MNT_DETACH) })
	mappedRoot(path("merged/g"))
	check("fsetid", path("merged/g"), "chmod low", "chmod low")   // a file of the image
	check("fsetid", path("merged/new"), "chmod low", "chmod low") // one the container makes
}

// idmapped mounts src on dst with the IDs of the user namespace that holder starts its
// process in, and reports false on a kernel without mount_setattr (before 5.12).
func idmapped(t *testing.T, src, dst string, holder *exec.Cmd) bool {
	t.Helper()
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Process.Kill(); _ = holder.Wait() }()
	ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/user", holder.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	tree, err := unix.OpenTree(unix.AT_FDCWD, src, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(tree)
	err = unix.MountSetattr(tree, "", unix.AT_EMPTY_PATH, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_IDMAP, Userns_fd: uint64(ns.Fd())})
	if errors.Is(err, unix.ENOSYS) {
		return false
	}
	if err := errors.Join(err, unix.MoveMount(tree, "", unix.AT_FDCWD, dst, unix.MOVE_MOUNT_F_EMPTY_PATH)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(dst, unix.MNT_DETACH) })
	return true
}

// ringSamples runs cmd and returns the records of the ring, read while it runs: a full
// ring would drop events.
func ringSamples(t *testing.T, events *ringbuf.Reader, cmd *exec.Cmd) [][]byte {
	t.Helper()
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	drainEvents(events)
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	var samples [][]byte
	for finished := false; ; {
		events.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if rec, err := events.Read(); err == nil {
			samples = append(samples, rec.RawSample)
		} else if finished {
			return samples
		} else {
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("%v: %s", err, out.String())
				}
				finished = true
			default:
			}
		}
	}
}

// userNamespaceCalls is what the root user of a namespace does in TestKernelTraceUserNamespace.
func userNamespaceCalls(t *testing.T, file string) {
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(file, unix.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	same, other := func() error { return unix.Fchown(fd, 0, 0) }, func() error { return unix.Fchown(fd, 1, 1) }
	if err := errors.Join(unix.Lchown(file, 0, 0), same(), other(), same(), unix.Fchmod(fd, 0o4755)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // the ids of one thread, which ends with its goroutine
		const keep, noSetuidFixup = ^uintptr(0), 1 << 2
		for _, call := range [][4]uintptr{
			{unix.SYS_PRCTL, unix.PR_SET_SECUREBITS, noSetuidFixup},
			{unix.SYS_SETRESGID, 0, 0, 0}, {unix.SYS_SETRESGID, 5, 5, 5}, {unix.SYS_SETREGID, keep, 0},
			{unix.SYS_SETRESUID, 0, 0, 0}, {unix.SYS_SETRESUID, 5, 5, 5}, {unix.SYS_SETREUID, keep, 0},
		} {
			if _, _, errno := unix.RawSyscall(call[0], call[1], call[2], call[3]); errno != 0 {
				t.Errorf("call %v: %v", call, errno)
			}
		}
	}()
	<-done
}

// The probe on accept is attached while a policy can match its events: when the change
// of the policies returns, and not after the last such policy went.
func TestKernelAcceptProbeFollowsThePolicies(t *testing.T) {
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" || os.Geteuid() != 0 {
		t.Skip("needs root and WAFIO_TEST_BPF_DIR")
	}
	tm := NewTraceManager(TraceManagerConfig{ObjectPath: filepath.Join(dir, "wafio_trace.o")}, log.New(io.Discard, "", 0))
	if err := tm.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tm.Stop() })
	// accepts counts the events of accept() that a process with one accept() and then
	// one accept4() leaves.
	accepts := func() int {
		cmd := exec.Command(testBinary(t), "-test.run=^TestTraceExecHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), execHelperEnv+"=accept")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("helper: %v %s", err, out)
		}
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			n, last := 0, false
			for _, e := range tm.FilterRecentEvents("network", 0, 1000) {
				switch {
				case int(e.PID) != cmd.Process.Pid || e.EventType != TraceAccept:
				case strings.HasSuffix(e.Description, "[accept]"):
					n++
				default:
					last = true // accept4, the second call
				}
			}
			if last {
				return n
			}
		}
		t.Fatal("no accept4 event")
		return 0
	}
	policy := EnforcementPolicy{ID: 7, Name: "accept", Enabled: true, Action: "alert", EventTypes: []string{TraceEventTypes[TraceAccept].Name}}
	full := policy
	full.EnforcementCoverage = "full"
	for _, step := range []struct {
		name     string
		policies []EnforcementPolicy
		want     int
	}{
		{"no policy", nil, 0},
		{"a policy that sees accept4 alone", []EnforcementPolicy{policy}, 0},
		{"a policy with full coverage", []EnforcementPolicy{full}, 1},
		{"no policy again", nil, 0},
	} {
		if err := tm.ReplacePolicies(step.policies); err != nil {
			t.Fatal(err)
		}
		var probes []string
		if step.want > 0 {
			probes = []string{"inet_csk_accept"}
		}
		checkProbesOnDemand(t, tm, step.name, probes)
		if got := accepts(); got != step.want {
			t.Errorf("%s: %d events of accept, want %d", step.name, got, step.want)
		}
	}
}

// A kernel function that is missing, and one the kernel has but refuses to probe,
// are not the same.
func TestKernelAttachFunction(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("attaching a kprobe needs root")
	}
	progs := traceObjectCollection(t).Programs
	missing := traceProbe{funcName: "trace_inet_accept", name: "wafio_no_such_function", kprobe: true}
	if _, err := attachFunction(missing, progs); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing function: %v", err)
	}
	for _, missing.mayBeAbsent = range []bool{false, true} {
		d := &demandProbe{probe: missing, progs: progs, attach: attachProbe}
		d.need(true)
		(&TraceManager{demand: []*demandProbe{d}}).demandSettled(nil)
		if attached, why := d.state(); attached || (why == "") != missing.mayBeAbsent {
			t.Errorf("on demand, may be absent %t: attached %t, missing %q", missing.mayBeAbsent, attached, why)
		}
	}
	refused := traceProbe{funcName: "trace_inet_accept", name: "do_syscall_64"}
	if _, err := attachFunction(refused, progs); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused function: %v", err)
	}
	if err := features.HaveBPFLinkKprobeMulti(); err != nil {
		t.Skipf("one link for many functions: %v", err)
	}
	refused.instead = []string{"trace_ia32_sys_functions"}
	l, err := attachFunction(refused, progs)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Error(err)
	}
}

// A call that a seccomp filter answers with the error of an unknown one did not run. What
// io_uring does in the thread at that moment leaves an event of its own, which does not
// name the descriptor of that call.
func TestKernelAnsweredCalls(t *testing.T) {
	coll, events := attachedTrace(t)
	// Each answered connect leaves a result: more than the ring holds.
	if err := coll.Maps["trace_config_map"].Put(uint32(0), [8]uint32{1, ^uint32(1 << (TraceConnExit - 1))}); err != nil {
		t.Fatal(err)
	}
	socket := func(family, kind int) int {
		fd, err := unix.Socket(family, kind|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		return fd
	}
	listen := func(fd int, at unix.Sockaddr) {
		if err := errors.Join(unix.Bind(fd, at), unix.Listen(fd, 128)); err != nil {
			t.Fatal(err)
		}
	}
	listener, local, udp := socket(unix.AF_INET, unix.SOCK_STREAM), socket(unix.AF_UNIX, unix.SOCK_STREAM), socket(unix.AF_INET, unix.SOCK_DGRAM)
	listen(listener, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
	listen(local, &unix.SockaddrUnix{Name: "@" + t.TempDir()})
	bound, err := unix.Getsockname(listener)
	if err != nil {
		t.Fatal(err)
	}
	to := bound.(*unix.SockaddrInet4)
	payload, sa := [1]byte{1}, unix.RawSockaddrInet4{Family: unix.AF_INET, Port: bits.ReverseBytes16(uint16(to.Port)), Addr: to.Addr}
	iov := unix.Iovec{Base: &payload[0], Len: 1}
	message := unix.Msghdr{Iov: &iov, Iovlen: 1, Name: (*byte)(unsafe.Pointer(&sa)), Namelen: unix.SizeofSockaddrInet4}
	connect := func() uringRequest {
		return uringRequest{op: uringConnect, fd: socket(unix.AF_INET, unix.SOCK_STREAM), addr: unsafe.Pointer(&sa), off: unix.SizeofSockaddrInet4}
	}
	accept := func() uringRequest {
		connected := make(chan error) // from another thread: a connect here ends an earlier accept4
		go func() { connected <- unix.Connect(socket(unix.AF_INET, unix.SOCK_STREAM), to) }()
		<-connected
		return uringRequest{op: uringAccept, fd: listener}
	}
	send := func() uringRequest {
		return uringRequest{op: uringSendmsg, fd: udp, addr: unsafe.Pointer(&message), size: 1}
	}
	const rounds = 10
	for _, tc := range []struct {
		name      string
		call      uint32
		before    func() // in the same thread, before the filter
		request   func() uringRequest
		typ, mark uint32
	}{
		{"connect", unix.SYS_CONNECT, func() { _ = unix.Connect(socket(unix.AF_INET, unix.SOCK_STREAM), to); _ = unix.Connect(local, to) }, connect, TraceConnect, 24},
		{"accept", unix.SYS_ACCEPT, func() {}, accept, TraceAccept, 18},
		{"accept4", unix.SYS_ACCEPT4, func() { _, _, _ = unix.Accept4(listener, 0); _, _, _ = unix.Accept4(local, 0) }, accept, TraceAccept, 18},
		{"sendto", unix.SYS_SENDTO, func() {
			_ = unix.Sendto(udp, payload[:], 0, to)
			_ = unix.Sendto(-1, payload[:], 0, &unix.SockaddrInet4{Port: to.Port, Addr: [4]byte{127, 0, 0, 2}})
		}, send, TraceSendto, 17},
		{"sendmsg", unix.SYS_SENDMSG, func() {}, send, TraceSendto, 17},
		{"sendmmsg", unix.SYS_SENDMMSG, func() {}, send, TraceSendto, 17},
	} {
		time.Sleep(time.Second) // a process has 32 sends recorded in one
		drainEvents(events)
		done := make(chan error)
		go func() {
			runtime.LockOSThread() // for good: the thread ends with its filter
			tc.before()
			err := answerCall(tc.call, unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS))
			for i := 0; i < rounds && err == nil; i++ {
				timeout := unix.Timespec{Nsec: 1e6}
				var wait func() error
				_, wait, err = uringSubmit(uringRequest{op: uringTimeout, flags: uringHardLink, fd: -1, addr: unsafe.Pointer(&timeout), size: 1}, tc.request())
				if err != nil {
					break
				}
				for end := time.Now().Add(3 * time.Millisecond); time.Now().Before(end); {
					_, _, _ = unix.RawSyscall6(uintptr(tc.call), uintptr(local), 0, 0, 0, 0, 0)
				}
				_ = wait()
			}
			done <- err
		}()
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		seen, named := 0, 0
		for _, e := range processEvents(events, os.Getpid()) {
			if e.EventType == tc.typ && e.call() == tc.mark {
				seen++
				if e.Detail != ^uint32(0) {
					named++
				}
			}
		}
		if seen != rounds || named != 0 {
			t.Errorf("%s: %d events of %d requests, %d with a descriptor", tc.name, seen, rounds, named)
		}
	}
}

// A connect whose address changes while it starts leaves a second event, with the address
// that the kernel took. A thread that shares the slot of the map can take the mark of the
// call away meanwhile: then the second event is there whether the address changed or not.
func TestKernelConnectRace(t *testing.T) {
	coll, events := attachedTrace(t)
	// The updates of the map below are calls too: more than the ring holds.
	if err := coll.Maps["trace_config_map"].Put(uint32(0), [8]uint32{1, 1 << (TraceConnect - 1)}); err != nil {
		t.Fatal(err)
	}
	t.Run("alone", func(t *testing.T) { connectRace(t, events, func(int) {}, false) })
	t.Run("in a shared slot", func(t *testing.T) {
		connectRace(t, events, func(tid int) {
			_ = coll.Maps["trace_called"].Put(uint32(tid)%4096, [5]uint64{1, unix.SYS_CONNECT})
		}, true)
	})
}

func connectRace(t *testing.T, events *ringbuf.Reader, beside func(tid int), shared bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	tid := unix.Gettid()
	sa := unix.RawSockaddrInet4{Family: unix.AF_INET, Port: 1, Addr: [4]byte{127, 0, 0, 1}}
	port := (*uint32)(unsafe.Pointer(&sa)) // with the family, which stays
	first := atomic.LoadUint32(port)
	var stop atomic.Bool
	go func() {
		for !stop.Load() {
			atomic.StoreUint32(port, first^2<<16)
			beside(tid)
			atomic.StoreUint32(port, first)
			beside(tid)
		}
	}()
	defer stop.Store(true)
	const rounds = 300
	changed := 0
	// On a busy host the other thread can be without a CPU for all rounds: go on until it hit one.
	for end := time.Now().Add(20 * time.Second); changed == 0 && time.Now().Before(end); {
		var want, got []uint16
		drainEvents(events)
		for range rounds {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unix.SizeofSockaddrInet4)
			peer, err := unix.Getpeername(fd)
			if errno != 0 || err != nil {
				t.Fatal(errno, err)
			}
			_ = unix.Close(fd)
			want = append(want, uint16(peer.(*unix.SockaddrInet4).Port))
		}
		for _, e := range processEvents(events, os.Getpid()) {
			switch {
			case e.EventType != TraceConnect:
			case e.call() == 0:
				got = append(got, e.Port)
			case e.call() == 24 && len(got) > 0 && (shared || got[len(got)-1] != e.Port):
				if got[len(got)-1] != e.Port {
					changed++
				}
				got[len(got)-1] = e.Port
			default:
				t.Errorf("event of call %d to port %d", e.call(), e.Port)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%d connects to %v, %d of them changed; the events name %v", len(want), want, changed, got)
		}
	}
	if changed == 0 {
		t.Error("no address changed while a connect started")
	}
}

// quietThread keeps the test on its thread and blocks the signal there with which Go
// interrupts a goroutine: the kernel would make a waiting connect again, a second event.
func quietThread(t *testing.T) {
	t.Helper()
	const bit = uint(unix.SIGURG) - 1
	var before, urgent unix.Sigset_t
	urgent.Val[bit/64] = 1 << (bit % 64)
	runtime.LockOSThread()
	if err := unix.PthreadSigmask(unix.SIG_BLOCK, &urgent, &before); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.PthreadSigmask(unix.SIG_SETMASK, &before, nil); err != nil {
			t.Error(err)
		}
		runtime.UnlockOSThread()
	})
}

// On a host where cgroup programs send every connection and message elsewhere, each
// leaves one event, with the address that the program asked for.
func TestKernelConnectRewritten(t *testing.T) {
	quietThread(t)
	_, events := attachedTrace(t)
	const root, asked, used = "/sys/fs/cgroup", 9, 10
	group, err := os.MkdirTemp(root, "wafio-itest-")
	if err != nil {
		t.Skipf("no cgroup v2: %v", err)
	}
	enter := func(group string) error {
		return os.WriteFile(filepath.Join(group, "cgroup.procs"), []byte("0"), 0)
	}
	if err := enter(group); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(enter(root), os.Remove(group)); err != nil {
			t.Error(err)
		}
	})
	const userPort = 24 // in struct bpf_sock_addr
	for _, at := range []cebpf.AttachType{cebpf.AttachCGroupInet4Connect, cebpf.AttachCGroupInet6Connect, cebpf.AttachCGroupUDP4Sendmsg} {
		prog, err := cebpf.NewProgram(&cebpf.ProgramSpec{Type: cebpf.CGroupSockAddr, AttachType: at, License: "GPL", Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R2, int32(bits.ReverseBytes16(used))),
			asm.StoreMem(asm.R1, userPort, asm.R2, asm.Word),
			asm.Mov.Imm(asm.R0, 1),
			asm.Return(),
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = prog.Close() })
		l, err := link.AttachCgroup(link.CgroupOptions{Path: group, Attach: at, Program: prog})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
	}
	v4, v6 := &unix.SockaddrInet4{Port: asked, Addr: [4]byte{127, 0, 0, 1}}, &unix.SockaddrInet6{Port: asked, Addr: [16]byte{15: 1}}
	for _, tc := range []struct {
		name         string
		family, kind int
		to           unix.Sockaddr
		send         bool
	}{
		{"TCP", unix.AF_INET, unix.SOCK_STREAM, v4, false},
		{"TCP over IPv6", unix.AF_INET6, unix.SOCK_STREAM, v6, false},
		{"UDP", unix.AF_INET, unix.SOCK_DGRAM, v4, false},
		{"UDP over IPv6", unix.AF_INET6, unix.SOCK_DGRAM, v6, false},
		{"message", unix.AF_INET, unix.SOCK_DGRAM, v4, true},
	} {
		fd, err := unix.Socket(tc.family, tc.kind|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		drainEvents(events)
		if tc.send {
			err = unix.Sendto(fd, []byte{1}, 0, tc.to)
		} else if err = unix.Connect(fd, tc.to); tc.kind == unix.SOCK_DGRAM && err == nil {
			// The program is at work: the kernel used the other port.
			var peer unix.Sockaddr
			if peer, err = unix.Getpeername(fd); err == nil && sockaddrPort(peer) != used {
				t.Errorf("%s: connected to port %d", tc.name, sockaddrPort(peer))
			}
		}
		if err != nil && err != unix.ECONNREFUSED {
			t.Errorf("%s: %v", tc.name, err)
		}
		_ = unix.Close(fd)
		var seen []string
		for _, e := range processEvents(events, os.Getpid()) {
			if e.EventType == TraceConnect || e.EventType == TraceSendto {
				seen = append(seen, fmt.Sprintf("call %d port %d", e.call(), e.Port))
			}
		}
		if want := []string{fmt.Sprintf("call 0 port %d", asked)}; !slices.Equal(seen, want) {
			t.Errorf("%s: events %v, want %v", tc.name, seen, want)
		}
	}
}

func sockaddrPort(sa unix.Sockaddr) int {
	if v4, ok := sa.(*unix.SockaddrInet4); ok {
		return v4.Port
	}
	return sa.(*unix.SockaddrInet6).Port
}

// The functions are found by their names: the agent sees no address.
func TestKernelFunctions(t *testing.T) {
	const table = `0000000000000000 t raw_sendmsg
0000000000000000 t raw_sendmsg	[can_raw]
0000000000000000 t udp_sendmsg.cold
0000000000000000 D show
`
	found, err := kernelFunctions(strings.NewReader(table), []string{"raw_sendmsg", "udp_sendmsg", "show"})
	if want := map[string]bool{"raw_sendmsg": true, "udp_sendmsg": false, "show": false}; err != nil || !maps.Equal(found, want) {
		t.Errorf("found %v, want %v (%v)", found, want, err)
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

	if os.Getenv("WAFIO_EBPF_VM_SCENARIOS") != "1" {
		t.Skip("the Kill rule ends every process of the machine that renames a file: set WAFIO_EBPF_VM_SCENARIOS=1 inside a disposable VM")
	}
	setRule(ActionKill)
	for _, tc := range []struct {
		do   string
		dies bool
	}{{"link", false}, {"rename", true}} {
		cmd := exec.Command(testBinary(t), "-test.run=^TestTraceExecHelper$", "-test.count=1")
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
	cmd := exec.Command(testBinary(t), "-test.run=^TestTraceExecHelper$", "-test.count=1")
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

// An exec by a relative path carries the directory it starts from, beside its arguments
// as long as they leave room for it.
func TestKernelTraceExecDirectory(t *testing.T) {
	_, events := attachedTrace(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(dir, "1/2/3/4/5/6/7/8/9")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	dirfd, err := unix.Open(filepath.Join(dir, "1"), unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dirfd) }()
	for _, tc := range []struct {
		name, cwd, path string
		dirfd           int
		args            []string
		want            string
	}{
		{"working directory", dir, "./none", unix.AT_FDCWD, []string{"a", "b", "c", "d"}, dir},
		{"no arguments", dir, "none", unix.AT_FDCWD, nil, dir},
		{"directory descriptor", dir, "none", dirfd, []string{"a"}, filepath.Join(dir, "1")},
		{"absolute path", dir, "/none", unix.AT_FDCWD, []string{"a"}, ""},
		{"fifth argument", dir, "./none", unix.AT_FDCWD, []string{"a", "b", "c", "d", "e"}, ""},
		{"last argument after empty ones", dir, "./none", unix.AT_FDCWD, []string{"a", "", "", "", "", "", "", "h"}, ""},
		{"deep directory", deep, "./none", unix.AT_FDCWD, []string{"a"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(tc.cwd)
			path, err := unix.BytePtrFromString(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			argv, err := syscall.SlicePtrFromStrings(append([]string{"x"}, tc.args...))
			if err != nil {
				t.Fatal(err)
			}
			drainEvents(events)
			trap, at := uintptr(unix.SYS_EXECVE), []uintptr{uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&argv[0])), 0, 0}
			if tc.dirfd != unix.AT_FDCWD {
				trap, at = unix.SYS_EXECVEAT, append([]uintptr{uintptr(tc.dirfd)}, at...)
			}
			at = append(at, 0)
			// No such program: the call fails and this process goes on.
			if _, _, errno := unix.Syscall6(trap, at[0], at[1], at[2], at[3], at[4], 0); errno != unix.ENOENT {
				t.Fatal(errno)
			}
			runtime.KeepAlive(argv)
			runtime.KeepAlive(path)
			for _, e := range processEvents(events, os.Getpid()) {
				if !isExecEventType(e.EventType) {
					continue
				}
				te := e.ToTraceEvent(0)
				if got := e.recordedDir(); got != tc.want || te.Filename != tc.path {
					t.Errorf("path %q, directory %q, want %q", te.Filename, got, tc.want)
				}
				if want := strings.Join(strings.Fields(strings.Join(tc.args, " ")), " "); te.Args != want {
					t.Errorf("arguments %q, want %q", te.Args, want)
				}
				return
			}
			t.Error("no exec event")
		})
	}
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
	case "userns":
		userNamespaceCalls(t, file)
		return
	case "setid": // chown to root, then set-ID
		if err := errors.Join(unix.Fchownat(unix.AT_FDCWD, file, 0, 0, 0), unix.Chmod(file, 0o4755)); err != nil {
			t.Fatal(err)
		}
		return
	case "fsetid": // set-user-ID, then set-group-ID, by descriptor
		fd, err := unix.Open(file, unix.O_RDWR|unix.O_CREAT, 0o644)
		if err := errors.Join(err, unix.Fchmod(fd, 0o4755), unix.Fchmod(fd, 0o6755)); err != nil {
			t.Fatal(err)
		}
		return
	case "accept":
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
		if err := errors.Join(err, unix.Listen(fd, 1)); err != nil {
			t.Fatal(err)
		}
		_, _, _ = unix.Syscall(unix.SYS_ACCEPT, uintptr(fd), 0, 0)
		_, _, _ = unix.Syscall6(unix.SYS_ACCEPT4, uintptr(fd), 0, 0, 0, 0, 0)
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
	coll, events := enabledTrace(t)
	attachTraceProbes(t, coll)
	return coll, events
}

// enabledTrace loads the object with every event on and attaches none of its programs.
func enabledTrace(t *testing.T) (*cebpf.Collection, *ringbuf.Reader) {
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
		read := e.ProcFlags&(traceEvtPathLate|traceEvtArgsUnreadable) == 0
		if (tc.sev == 0 || te.Severity == tc.sev) && (read || !tc.read) && (tc.path == "" || te.Filename == tc.path) && (tc.args == "" || te.Args == tc.args) {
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
