//go:build linux && amd64

package ebpf

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// costCase is one system call whose time is taken with and without the probes.
type costCase struct {
	name string
	call func()
}

// TestKernelTraceSyscallCost logs what the attached trace object adds to single
// system calls: the ones the probes gate in the kernel (mmap, sendmsg, accept),
// some they export, and one no probe is on. It asserts nothing, so run it with
// the objects of two builds and compare:
//
//	LAB_TESTS='^TestKernelTraceSyscallCost$' scripts/kernel-lab/run.sh debian11 debian13
func TestKernelTraceSyscallCost(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("WAFIO_EBPF_VM_SCENARIOS") != "1" {
		t.Skip("a measurement for the kernel lab")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cases := costCases(t)
	before := make([]time.Duration, len(cases))
	for i, c := range cases {
		before[i] = medianCall(c.call)
	}

	coll := traceObjectCollection(t)
	if err := coll.Maps["trace_config_map"].Update(uint32(0), [8]uint32{1, 0xFFFFFFFF}, cebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	events, err := ringbuf.NewReader(coll.Maps["trace_events"])
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	go func() {
		var record ringbuf.Record
		for events.ReadInto(&record) == nil {
		}
	}()
	attachTraceProbes(t, coll)
	setOpenDefer(t, coll, 1)
	for i, c := range cases {
		after := medianCall(c.call)
		t.Logf("COST %-22s untraced %6d ns  traced %6d ns  added %6d ns", c.name, before[i].Nanoseconds(), after.Nanoseconds(), (after - before[i]).Nanoseconds())
	}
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

// medianCall times call in batches, with a pause between them so the ring
// reader keeps up, and returns the median batch per call.
func medianCall(call func()) time.Duration {
	const batches, size = 201, 200
	times := make([]time.Duration, batches)
	for b := range times {
		start := time.Now()
		for range size {
			call()
		}
		times[b] = time.Since(start) / size
		time.Sleep(time.Millisecond)
	}
	slices.Sort(times)
	return times[batches/2]
}

func costCases(t *testing.T) []costCase {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	cstr := func(s string) uintptr {
		b, err := unix.BytePtrFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { runtime.KeepAlive(b) })
		return uintptr(unsafe.Pointer(b))
	}
	socket := func(kind int) int {
		fd, err := unix.Socket(unix.AF_INET, kind|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			t.Fatal(err)
		}
		return fd
	}
	sink, sender, listener := socket(unix.SOCK_DGRAM), socket(unix.SOCK_DGRAM), socket(unix.SOCK_STREAM)
	to, err := unix.Getsockname(sink)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(listener, 16); err != nil {
		t.Fatal(err)
	}
	if err := unix.Connect(sender, to); err != nil {
		t.Fatal(err)
	}
	// A unix and a TCP connection with a full send buffer: a send returns at once.
	local, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = errors.Join(unix.Close(local[0]), unix.Close(local[1])) })
	busy, client := socket(unix.SOCK_STREAM), socket(unix.SOCK_STREAM)
	peer, err := unix.Getsockname(busy)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(busy, 16); err != nil {
		t.Fatal(err)
	}
	if err := unix.Connect(client, peer); err != nil && err != unix.EINPROGRESS {
		t.Fatal(err)
	}
	for _, fd := range []int{local[0], client} {
		for refused := 0; refused < 50; { // TCP moves some to the receiver a little later
			if _, err := unix.SendmsgN(fd, make([]byte, 1<<16), nil, nil, 0); err != nil {
				refused++
				time.Sleep(time.Millisecond)
			}
		}
	}
	localListener, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(localListener) })
	if err := errors.Join(unix.Bind(localListener, &unix.SockaddrUnix{Name: "@" + dir}), unix.Listen(localListener, 16)); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(file, unix.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	abs, rel, missing := cstr(file), cstr("f"), cstr(filepath.Join(dir, "missing"))
	cwd := unix.AT_FDCWD
	open := func(path uintptr) func() {
		return func() {
			if got, _, errno := unix.Syscall6(unix.SYS_OPENAT, uintptr(cwd), path, unix.O_RDONLY, 0, 0, 0); errno == 0 {
				_ = unix.Close(int(got))
			}
		}
	}
	return []costCase{
		{"getppid (no probe)", func() { _, _, _ = unix.RawSyscall(unix.SYS_GETPPID, 0, 0, 0) }},
		{"mmap rw + munmap", func() {
			if p, _, errno := unix.Syscall6(unix.SYS_MMAP, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON, ^uintptr(0), 0); errno == 0 {
				_, _, _ = unix.Syscall(unix.SYS_MUNMAP, p, 4096, 0)
			}
		}},
		{"sendmsg unix", func() { _, _ = unix.SendmsgN(local[0], []byte{1}, nil, nil, 0) }},
		{"sendmsg TCP", func() { _, _ = unix.SendmsgN(client, []byte{1}, nil, nil, 0) }},
		{"sendmsg UDP connected", func() { _, _ = unix.SendmsgN(sender, []byte{1}, nil, nil, 0) }},
		{"write UDP connected", func() { _, _ = unix.Write(sender, []byte{1}) }},
		{"sendmsg UDP addressed", func() { _, _ = unix.SendmsgN(sender, []byte{1}, nil, to, 0) }},
		{"sendto UDP addressed", func() { _ = unix.Sendto(sender, []byte{1}, 0, to) }},
		{"accept unix (EAGAIN)", func() { _, _, _ = unix.Syscall(unix.SYS_ACCEPT, uintptr(localListener), 0, 0) }},
		{"accept TCP (EAGAIN)", func() { _, _, _ = unix.Syscall(unix.SYS_ACCEPT, uintptr(listener), 0, 0) }},
		{"accept4 (EAGAIN)", func() { _, _, _ = unix.Syscall6(unix.SYS_ACCEPT4, uintptr(listener), 0, 0, 0, 0, 0) }},
		{"open absolute + close", open(abs)},
		{"open relative + close", open(rel)},
		{"unlinkat missing", func() { _, _, _ = unix.Syscall(unix.SYS_UNLINKAT, uintptr(cwd), missing, 0) }},
		{"fchmod", func() { _ = unix.Fchmod(fd, 0o600) }},
		{"dup2 high fd", func() { _, _, _ = unix.Syscall(unix.SYS_DUP2, uintptr(fd), 200, 0) }},
		{"tgkill self, signal 0", func() { _ = unix.Tgkill(unix.Getpid(), unix.Gettid(), 0) }},
	}
}
