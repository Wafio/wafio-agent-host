//go:build linux && amd64

package ebpf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// twinCall is a system call and the one of a 32-bit program that does the same. A string in
// args is a path.
type twinCall struct {
	name string
	nr   uintptr
	nr32 uint32
	args []any
	// ids16 is how many of the last arguments are IDs, of which the 32-bit call takes the
	// lower 16 bits.
	ids16 int
}

const (
	idKeep = ^uint32(0)
	cwd32  = ^uint32(99) // AT_FDCWD
)

// A change of a mode, an owner or an ID by a 32-bit call leaves the event that the 64-bit call
// leaves in the same place, or none where that leaves none: the same severity, path and IDs.
// Its mark says that it is a 32-bit one, or the name that the 64-bit call has there, and that
// no Kill policy kills for it.
func TestKernelTrace32BitChanges(t *testing.T) {
	_, events := attachedTrace(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	file := filepath.Join(dir, "f")
	writeFile(t, file, "", 0o600)
	fd, err := unix.Open(file, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	dirfd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dirfd) }()
	f, d := uint32(fd), uint32(dirfd)

	calls := []twinCall{
		{name: "chmod", nr: unix.SYS_CHMOD, nr32: 15, args: []any{"f", uint32(0o644)}},
		{name: "chmod set-ID", nr: unix.SYS_CHMOD, nr32: 15, args: []any{file, uint32(0o4755)}},
		{name: "fchmodat", nr: unix.SYS_FCHMODAT, nr32: 306, args: []any{d, "f", uint32(0o755)}},
		{name: "fchmodat set-ID", nr: unix.SYS_FCHMODAT, nr32: 306, args: []any{cwd32, "f", uint32(0o2755)}},
		{name: "fchmod", nr: unix.SYS_FCHMOD, nr32: 94, args: []any{f, uint32(0o755)}},
		{name: "fchmod set-ID", nr: unix.SYS_FCHMOD, nr32: 94, args: []any{f, uint32(0o4755)}},
		{name: "fchmod that adds nothing", nr: unix.SYS_FCHMOD, nr32: 94, args: []any{f, uint32(0o600)}},
		{name: "chown", nr: unix.SYS_CHOWN, nr32: 212, args: []any{"f", uint32(70000), uint32(70001)}},
		{name: "chown to root", nr: unix.SYS_CHOWN, nr32: 212, args: []any{file, uint32(0), uint32(0)}},
		{name: "lchown to root", nr: unix.SYS_LCHOWN, nr32: 198, args: []any{file, uint32(0), idKeep}},
		{name: "fchownat", nr: unix.SYS_FCHOWNAT, nr32: 298, args: []any{d, "f", uint32(5), uint32(6), uint32(0)}},
		{name: "fchownat to root", nr: unix.SYS_FCHOWNAT, nr32: 298, args: []any{cwd32, file, uint32(0), uint32(0), uint32(0)}},
		{name: "fchown", nr: unix.SYS_FCHOWN, nr32: 207, args: []any{f, uint32(70000), uint32(0)}},
		{name: "fchown to root", nr: unix.SYS_FCHOWN, nr32: 207, args: []any{f, uint32(0), uint32(0)}},
		{name: "fchown to the owner it has", nr: unix.SYS_FCHOWN, nr32: 207, args: []any{f, uint32(1000), uint32(0)}},
		{name: "fchown of the group alone", nr: unix.SYS_FCHOWN, nr32: 207, args: []any{f, idKeep, uint32(0)}},
		{name: "setuid", nr: unix.SYS_SETUID, nr32: 213, args: []any{uint32(70000)}},
		{name: "setuid to root", nr: unix.SYS_SETUID, nr32: 213, args: []any{uint32(0)}},
		{name: "setgid", nr: unix.SYS_SETGID, nr32: 214, args: []any{uint32(70000)}},
		{name: "setgid to root", nr: unix.SYS_SETGID, nr32: 214, args: []any{uint32(0)}},
		{name: "setreuid", nr: unix.SYS_SETREUID, nr32: 203, args: []any{uint32(70000), uint32(70000)}},
		{name: "setreuid to root", nr: unix.SYS_SETREUID, nr32: 203, args: []any{idKeep, uint32(0)}},
		{name: "setregid", nr: unix.SYS_SETREGID, nr32: 204, args: []any{uint32(70000), uint32(70000)}},
		{name: "setregid to root", nr: unix.SYS_SETREGID, nr32: 204, args: []any{uint32(0), uint32(0)}},
		{name: "setresuid", nr: unix.SYS_SETRESUID, nr32: 208, args: []any{uint32(70000), uint32(70000), idKeep}},
		{name: "setresuid of the effective ID", nr: unix.SYS_SETRESUID, nr32: 208, args: []any{idKeep, uint32(70000), idKeep}},
		{name: "setresuid to root", nr: unix.SYS_SETRESUID, nr32: 208, args: []any{idKeep, idKeep, uint32(0)}},
		{name: "setresgid", nr: unix.SYS_SETRESGID, nr32: 210, args: []any{uint32(70000), uint32(70000), idKeep}},
		{name: "setresgid to root", nr: unix.SYS_SETRESGID, nr32: 210, args: []any{idKeep, idKeep, uint32(0)}},

		{name: "chown of 16 bits", nr: unix.SYS_CHOWN, nr32: 182, args: []any{"f", uint32(0), idKeep}, ids16: 2},
		{name: "lchown of 16 bits", nr: unix.SYS_LCHOWN, nr32: 16, args: []any{"f", uint32(0), idKeep}, ids16: 2},
		{name: "fchown of 16 bits", nr: unix.SYS_FCHOWN, nr32: 95, args: []any{f, uint32(0), uint32(7)}, ids16: 2},
		{name: "fchown of 16 bits of the group alone", nr: unix.SYS_FCHOWN, nr32: 95, args: []any{f, idKeep, uint32(7)}, ids16: 2},
		{name: "setuid of 16 bits", nr: unix.SYS_SETUID, nr32: 23, args: []any{uint32(0)}, ids16: 1},
		{name: "setgid of 16 bits", nr: unix.SYS_SETGID, nr32: 46, args: []any{uint32(0)}, ids16: 1},
		{name: "setreuid of 16 bits", nr: unix.SYS_SETREUID, nr32: 70, args: []any{idKeep, uint32(0)}, ids16: 2},
		{name: "setregid of 16 bits", nr: unix.SYS_SETREGID, nr32: 71, args: []any{idKeep, uint32(0)}, ids16: 2},
		{name: "setresuid of 16 bits", nr: unix.SYS_SETRESUID, nr32: 164, args: []any{uint32(5), idKeep, uint32(0)}, ids16: 3},
		{name: "setresgid of 16 bits", nr: unix.SYS_SETRESGID, nr32: 170, args: []any{uint32(5), idKeep, uint32(0)}, ids16: 3},
	}
	if kernelAtLeast(kernelRelease(t), 6, 6) {
		calls = append(calls, twinCall{name: "fchmodat2 set-ID", nr: unix.SYS_FCHMODAT2, nr32: 452, args: []any{d, "f", uint32(0o4755), uint32(unix.AT_SYMLINK_NOFOLLOW)}})
	}

	const keepsCaps = 1 << 2 // SECBIT_NO_SETUID_FIXUP
	for _, who := range []struct {
		name string
		caps uintptr
		user bool
	}{{name: "root"}, {name: "a user with capabilities", caps: keepsCaps, user: true}, {name: "a user", user: true}} {
		t.Run(who.name, func(t *testing.T) {
			recorded := 0
			for _, tc := range calls {
				var got [2]*RawTraceEvent
				for i := range got {
					if err := os.Chmod(file, 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Chown(file, 1000, 1000); err != nil {
						t.Fatal(err)
					}
					do := tc.wide(t)
					if i == 1 {
						do = tc.narrow(t)
					}
					done := make(chan string)
					go func() { // the IDs are those of one thread, which ends with its goroutine
						runtime.LockOSThread()
						if who.user {
							_ = unix.Prctl(unix.PR_SET_SECUREBITS, who.caps, 0, 0, 0)
							_, _, _ = unix.RawSyscall(unix.SYS_SETRESGID, 1000, 1000, 1000)
							_, _, _ = unix.RawSyscall(unix.SYS_SETRESUID, 1000, 1000, 1000)
						}
						drainEvents(events)
						do()
						var err string
						got[i], err = oneChange(events)
						done <- err
					}()
					if err := <-done; err != "" {
						t.Errorf("%s, 32-bit %t: %s", tc.name, i == 1, err)
					}
				}
				wide, narrow := got[0], got[1]
				if wide == nil || narrow == nil {
					if wide != narrow {
						t.Errorf("%s: recorded %t as a 64-bit call and %t as a 32-bit one", tc.name, wide != nil, narrow != nil)
					}
					continue
				}
				recorded++
				want := wide.call()
				if want == 0 {
					want = 25
				}
				a, b := wide.ToTraceEvent(0), narrow.ToTraceEvent(0)
				if narrow.call() != want {
					t.Errorf("%s: call %d, want %d", tc.name, narrow.call(), want)
				}
				if wide.ProcFlags&traceEvtDetectOnly != 0 || narrow.ProcFlags&traceEvtDetectOnly == 0 {
					t.Errorf("%s: flags %#x as a 64-bit call and %#x as a 32-bit one, want the detect-only mark on the second", tc.name, wide.ProcFlags, narrow.ProcFlags)
				}
				if want == 25 {
					a.Description += " [32-bit call]"
				}
				b.Timestamp, b.TimestampNs, b.MonotonicNs, b.TID = a.Timestamp, a.TimestampNs, a.MonotonicNs, a.TID
				if !reflect.DeepEqual(a, b) {
					t.Errorf("%s:\n64-bit %+v\n32-bit %+v", tc.name, a, b)
				}
			}
			if recorded < len(calls)/2 {
				t.Errorf("%d of %d calls recorded", recorded, len(calls))
			}
		})
	}
}

// wide is the 64-bit call.
func (c twinCall) wide(t *testing.T) func() {
	t.Helper()
	var args [6]uintptr
	for i, a := range c.args {
		switch a := a.(type) {
		case string:
			p, err := unix.BytePtrFromString(a)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { runtime.KeepAlive(p) })
			args[i] = uintptr(unsafe.Pointer(p))
		case uint32:
			args[i] = uintptr(int(int32(a)))
		}
	}
	return func() { _, _, _ = unix.RawSyscall6(c.nr, args[0], args[1], args[2], args[3], args[4], args[5]) }
}

// narrow is the 32-bit one.
func (c twinCall) narrow(t *testing.T) func() {
	return func() {
		_ = call32(t, c.nr32, func(low func([]byte) uint32) (args []uint32) {
			for i, a := range c.args {
				switch a := a.(type) {
				case string:
					args = append(args, low([]byte(a)))
				case uint32:
					if i >= len(c.args)-c.ids16 {
						a = a&0xffff | 0xabcd0000
					}
					args = append(args, a)
				}
			}
			return args
		})
	}
}

// oneChange is the event of this process on a mode, an owner or an ID, nil for none.
func oneChange(events *ringbuf.Reader) (one *RawTraceEvent, err string) {
	for _, e := range processEvents(events, os.Getpid()) {
		switch e.EventType {
		case TraceChmod, TraceChown, TraceSetuid, TraceSetgid:
			if one != nil {
				err += fmt.Sprintf("a second event, %+v; ", e.ToTraceEvent(0))
			}
			one = e
		}
	}
	return one, err
}

// A function that refuses its probe, and a call without one, cost only that call, and the
// error names them.
func TestKernelTrace32BitCallsWithoutAFunction(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("attaching a kprobe needs root")
	}
	const none = "wafio_no_such_function"
	l, err := attachEach([]string{"__ia32_sys_brk", none, "__ia32_sys_chmod"}, traceObjectCollection(t).Programs["trace_ia32_sys_call"], missingCalls{})
	var missing missingCalls
	if l == nil || !errors.As(err, &missing) || len(missing) != 1 || missing[none] == "" {
		t.Fatalf("attached %t, missing %v", l != nil, err)
	}
	if err := l.Close(); err != nil {
		t.Error(err)
	}
	functions, missing := foundIA32(map[string]bool{"__x64_sys_chmod": true, "__x64_sys_chown": true, "__ia32_sys_chown16": true, "__ia32_compat_sys_execve": true})
	slices.Sort(functions)
	if !slices.Equal(functions, []string{"__ia32_compat_sys_execve", "__ia32_sys_chown16"}) || len(missing) != 1 || missing["32-bit chmod"] == "" {
		t.Errorf("functions %v, missing %v", functions, missing)
	}
}

// socket, bind and listen through io_uring leave the event of the system call, marked as one
// that no Kill policy kills for, and the system call leaves its own alone.
func TestKernelTraceUringSockets(t *testing.T) {
	_, events := attachedTrace(t)
	hasSocket, hasBind := kernelHas(t, "__sys_socket_file"), kernelHas(t, "io_bind")
	if atLeast := kernelAtLeast(kernelRelease(t), 6, 11); hasBind != atLeast || hasBind != kernelHas(t, "io_listen") || hasBind && !kernelHas(t, "__sys_bind_socket") {
		t.Fatalf("bind and listen of io_uring in this kernel: %t, want %t", hasBind, atLeast)
	}
	const uringSocket, uringBind, uringListen = 45, 56, 57
	socket := func(family, kind int) int {
		fd, err := unix.Socket(family, kind|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		return fd
	}
	in4 := func(port uint16) []byte {
		return []byte{unix.AF_INET, 0, byte(port >> 8), byte(port), 127, 0, 0, 1, 15: 0}
	}
	in6 := func(port uint16) []byte {
		return []byte{unix.AF_INET6, 0, byte(port >> 8), byte(port), 23: 1, 27: 0}
	}
	local := func(name string) []byte { return append([]byte{unix.AF_UNIX, 0}, name+"\x00"...) }
	dir := t.TempDir()

	type socketCall struct {
		name string
		has  bool
		typ  uint32
		// call runs it, through io_uring when worker is not nil.
		call func(worker *bool) error
	}
	uring := func(r uringRequest, worker bool) error {
		if worker {
			r.flags = uringAsync
		}
		_, wait, err := uringSubmit(r)
		if err != nil {
			return err
		}
		return wait()
	}
	makes := func(name string, family, kind, proto int) socketCall {
		return socketCall{name, hasSocket, TraceSocket, func(worker *bool) error {
			if worker != nil {
				return uring(uringRequest{op: uringSocket, fd: family, off: uint64(kind), size: uint32(proto)}, *worker)
			}
			fd, err := unix.Socket(family, kind, proto)
			if err == nil {
				err = unix.Close(fd)
			}
			return err
		}}
	}
	binds := func(name string, family int, addr []byte) socketCall {
		return socketCall{name, hasBind, TraceBind, func(worker *bool) error {
			fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer func() { _ = unix.Close(fd) }() // the next call binds the same address
			if worker != nil {
				return uring(uringRequest{op: uringBind, fd: fd, addr: unsafe.Pointer(&addr[0]), off: uint64(len(addr))}, *worker)
			}
			if _, _, errno := unix.Syscall(unix.SYS_BIND, uintptr(fd), uintptr(unsafe.Pointer(&addr[0])), uintptr(len(addr))); errno != 0 {
				return errno
			}
			return nil
		}}
	}
	listener := socket(unix.AF_INET, unix.SOCK_STREAM)
	for _, tc := range []socketCall{
		makes("socket", unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0),
		makes("socket of UDP over IPv6", unix.AF_INET6, unix.SOCK_DGRAM, 0),
		makes("raw socket", unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP),
		makes("raw socket of ESP", unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ESP),
		makes("netlink socket", unix.AF_NETLINK, unix.SOCK_RAW, 0),
		binds("bind", unix.AF_INET, in4(0)),
		binds("bind of a low port", unix.AF_INET, in4(81)),
		binds("bind over IPv6", unix.AF_INET6, in6(8081)),
		binds("bind of an abstract name", unix.AF_UNIX, local("\x00"+dir)),
		{"listen", hasBind, TraceListen, func(worker *bool) error {
			if worker != nil {
				return uring(uringRequest{op: uringListen, fd: listener, size: 77}, *worker)
			}
			return unix.Listen(listener, 77)
		}},
	} {
		if !tc.has {
			in := false
			if err := tc.call(&in); err != unix.EINVAL {
				t.Errorf("%s: %v without its function in this kernel, want EINVAL", tc.name, err)
			}
			t.Logf("%s: not in this kernel", tc.name)
			continue
		}
		var want *TraceEvent
		for _, how := range []string{"system call", "io_uring", "worker"} {
			var worker *bool
			if how != "system call" {
				worker = new(bool)
				*worker = how == "worker"
			}
			drainEvents(events)
			if err := tc.call(worker); err != nil {
				t.Errorf("%s, %s: %v", tc.name, how, err)
			}
			var got []TraceEvent
			var calls []uint32
			detectOnly := false
			for _, e := range processEvents(events, os.Getpid()) {
				// A bind and a listen of the test make their socket with the system call.
				if e.EventType == tc.typ && (tc.typ != TraceSocket || worker == nil || e.call() != 0) {
					got, calls = append(got, e.ToTraceEvent(0)), append(calls, e.call())
					detectOnly = e.ProcFlags&traceEvtDetectOnly != 0
				}
			}
			if len(got) != 1 {
				t.Errorf("%s, %s: %d events: %+v", tc.name, how, len(got), got)
				continue
			}
			if detectOnly != (worker != nil) {
				t.Errorf("%s, %s: detect-only mark %t", tc.name, how, detectOnly)
			}
			if worker == nil {
				want = &got[0]
				if calls[0] != 0 {
					t.Errorf("%s: call %d", tc.name, calls[0])
				}
				continue
			}
			if want == nil {
				continue
			}
			g := got[0]
			if calls[0] != 27 || g.Severity != want.Severity || g.Addr != want.Addr || g.Port != want.Port || g.AddrFamily != want.AddrFamily ||
				tc.typ == TraceSocket && g.Detail != want.Detail || g.Flags != want.Flags {
				t.Errorf("%s, %s: call %d\n%+v, want\n%+v", tc.name, how, calls[0], g, *want)
			}
			wantText := want.Description + " [io_uring]"
			if g.Description != wantText {
				t.Errorf("%s, %s: %q, want %q", tc.name, how, g.Description, wantText)
			}
		}
	}

	// bind() of a 32-bit program is no work of io_uring.
	fd := uint32(socket(unix.AF_INET, unix.SOCK_STREAM))
	drainEvents(events)
	if err := call32(t, 361, func(low func([]byte) uint32) []uint32 { return []uint32{fd, low(in4(0)), 16} }); err != nil {
		t.Errorf("32-bit bind: %v", err)
	}
	for _, e := range processEvents(events, os.Getpid()) {
		if e.EventType == TraceBind {
			t.Errorf("32-bit bind left %+v", e.ToTraceEvent(0))
		}
	}
}
