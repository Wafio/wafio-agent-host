//go:build linux

package ebpf

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// openPathCase is one way to open a path through the trace probes.
type openPathCase struct {
	name  string
	entry func() (link.Link, error)
	exit  string
	path  string
	open  func(path uintptr) (uintptr, unix.Errno)
	want  uint32 // severity, 0 for any
}

// openAndClose opens the string at path and closes the descriptor it gets.
func (c openPathCase) openAndClose(path uintptr) unix.Errno {
	fd, errno := c.open(path)
	if errno == 0 {
		_ = unix.Close(int(fd))
	}
	return errno
}

// A path on a page the thread never touched is not mapped when the entry probe
// runs, and the helper that reads it cannot fault a page in. The open still
// has to arrive with its path: the exit probe reads it again, after the
// syscall mapped the page. Each case maps a fresh file page, never reads it,
// and opens the path stored on it, as a freshly forked child does with a
// string in its binary. Before that, the same open with the wait off must
// leave with an empty path, or the kernel read the path at entry and the exit
// read is not what the case would test.
func TestKernelOpenPathOnUntouchedPage(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("attaching the open programs needs root")
	}
	coll := traceObjectCollection(t)
	// struct trace_config: enabled, open events only, every severity, no PID filter.
	if err := coll.Maps["trace_config_map"].Update(uint32(0), [8]uint32{1, 1 << (TraceOpen - 1)}, cebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	events, err := ringbuf.NewReader(coll.Maps["trace_events"])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = events.Close() })
	candidates, err := ringbuf.NewReader(coll.Maps[traceMapPriorityEvents])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = candidates.Close() })

	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cwd := unix.AT_FDCWD

	for _, tc := range []openPathCase{
		{
			name:  "openat",
			entry: tracepointLink(coll, "sys_enter_openat"),
			exit:  "sys_exit_openat",
			path:  existing,
			open: func(path uintptr) (uintptr, unix.Errno) {
				fd, _, errno := unix.Syscall6(unix.SYS_OPENAT, uintptr(cwd), path, unix.O_RDONLY|unix.O_CLOEXEC, 0, 0, 0)
				return fd, errno
			},
		},
		{
			name:  "openat2",
			entry: tracepointLink(coll, "sys_enter_openat2"),
			exit:  "sys_exit_openat2",
			path:  existing,
			open: func(path uintptr) (uintptr, unix.Errno) {
				how := unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC}
				fd, _, errno := unix.Syscall6(unix.SYS_OPENAT2, uintptr(cwd), path, uintptr(unsafe.Pointer(&how)), unsafe.Sizeof(how), 0, 0)
				return fd, errno
			},
		},
		{
			// The kprobe twin of the openat entry, which kernels from 6.19 use.
			name: "openat through the kprobe twin",
			entry: func() (link.Link, error) {
				prog := coll.Programs["trace_ksys_openat"]
				if prog == nil {
					return nil, nil
				}
				return link.Kprobe("__x64_sys_openat", prog, nil)
			},
			exit: "sys_exit_openat",
			path: existing,
			open: func(path uintptr) (uintptr, unix.Errno) {
				fd, _, errno := unix.Syscall6(unix.SYS_OPENAT, uintptr(cwd), path, unix.O_RDONLY|unix.O_CLOEXEC, 0, 0, 0)
				return fd, errno
			},
		},
		{
			// The path sets the severity, so the late path must raise it too.
			name:  "sensitive path",
			entry: tracepointLink(coll, "sys_enter_openat"),
			exit:  "sys_exit_openat",
			path:  "/etc/shadow",
			open: func(path uintptr) (uintptr, unix.Errno) {
				fd, _, errno := unix.Syscall6(unix.SYS_OPENAT, uintptr(cwd), path, unix.O_RDONLY|unix.O_CLOEXEC, 0, 0, 0)
				return fd, errno
			},
			want: SevHigh,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry, err := tc.entry()
			if err != nil {
				t.Skipf("cannot attach the entry probe: %v", err)
			}
			if entry == nil {
				t.Skip("no such program in this object")
			}
			t.Cleanup(func() { _ = entry.Close() })
			exit, err := link.Tracepoint("syscalls", tc.exit, coll.Programs["trace_"+tc.exit], nil)
			if err != nil {
				t.Skipf("cannot attach %s: %v", tc.exit, err)
			}
			t.Cleanup(func() { _ = exit.Close() })

			// First show that the entry read fails. Unarmed, the open leaves at
			// entry with whatever the entry probe read, so a kernel that faults
			// the string in before the program runs (the syscall tracepoints of
			// 6.19 and later) would pass the real case below on the entry read
			// and never test the exit read.
			setOpenDefer(t, coll, 0)
			drainEvents(events)
			probe := untouchedPage(t, dir, tc.name+" entry probe", tc.path)
			tc.openAndClose(probe)
			e, _, err := nextOpen(events, func(path string) bool { return path == "" || path == tc.path })
			if err != nil {
				t.Fatalf("the entry probe exported no open of %q: %v", tc.path, err)
			}
			if got := unix.ByteSliceToString(e.Filename[:]); got != "" {
				t.Skipf("this kernel reads the path of an untouched page at entry (%q): the exit read cannot be tested here", got)
			}
			if e.ProcFlags&traceEvtPathLate == 0 {
				t.Errorf("an open that lost its path at entry carries no mark: flags %#x", e.ProcFlags)
			}

			// Then arm it and open from a page nothing has read. Whatever this
			// process opened while the probes attached is not the open under
			// test, and the ring should hold only that one.
			setOpenDefer(t, coll, 1)
			drainEvents(events)
			page := untouchedPage(t, dir, tc.name, tc.path)
			errno := tc.openAndClose(page)

			e, others, err := nextOpen(events, func(path string) bool { return path == tc.path })
			if err != nil {
				t.Fatalf("no open event carried %q (%d other open events of this process): %v", tc.path, others, err)
			}
			if e.ProcFlags&traceEvtOpenResult == 0 || (errno == 0) != (e.RetVal >= 0) {
				t.Errorf("result of the open: flags %#x, ret %d, errno %v", e.ProcFlags, e.RetVal, errno)
			}
			if e.ProcFlags&traceEvtPathLate == 0 {
				t.Errorf("a path read at exit carries no mark: flags %#x", e.ProcFlags)
			}
			if tc.want != 0 && e.Severity != tc.want {
				t.Errorf("severity %d, want %d", e.Severity, tc.want)
			}
			if e.Aux != 0 {
				t.Errorf("the wait left aux %d in the event", e.Aux)
			}

			// With a Kill policy on the file name, the path read at exit sends the open
			// to the ring of the kill candidates.
			if err := errors.Join(coll.Maps[traceMapPriorityNames].Put(traceNameHash(filepath.Base(tc.path)), uint8(1)),
				coll.Maps[traceMapPriorityCtl].Put(uint32(0), [2]uint32{1, 1})); err != nil {
				t.Fatal(err)
			}
			tc.openAndClose(untouchedPage(t, dir, tc.name+" named by a policy", tc.path))
			_, _, err = nextOpen(candidates, func(path string) bool { return path == tc.path })
			if off := coll.Maps[traceMapPriorityCtl].Put(uint32(0), [2]uint32{}); err != nil || off != nil {
				t.Errorf("no kill candidate for %q: %v, %v", tc.path, err, off)
			}
		})
	}
}

// untouchedPage maps a file page that holds path and nothing else, and returns
// its address. Nothing reads it: a fresh mapping has no page table entry until
// a thread touches it.
func untouchedPage(t *testing.T, dir, name, path string) uintptr {
	t.Helper()
	page := make([]byte, unix.Getpagesize())
	copy(page, path)
	file := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
	if err := os.WriteFile(file, page, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := unix.Mmap(int(f.Fd()), 0, len(page), unix.PROT_READ, unix.MAP_PRIVATE)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Munmap(mapping) })
	return uintptr(unsafe.Pointer(&mapping[0]))
}

// setOpenDefer arms (1) or disarms (0) the wait of opens for their result and
// their path.
func setOpenDefer(t *testing.T, coll *cebpf.Collection, deferOpens uint32) {
	t.Helper()
	if err := coll.Maps["trace_open_ctl"].Put(uint32(0), traceOpenCtl{Defer: deferOpens}); err != nil {
		t.Fatal(err)
	}
}

// nextOpen reads the ring until an open event of this process has a path that
// accept takes, and returns it with the number of this process's open events
// it passed over.
func nextOpen(events *ringbuf.Reader, accept func(path string) bool) (*RawTraceEvent, int, error) {
	events.SetDeadline(time.Now().Add(2 * time.Second))
	passed := 0
	for {
		rec, err := events.Read()
		if err != nil {
			return nil, passed, err
		}
		e, err := ParseRawTraceEvent(rec.RawSample)
		if err != nil || e.EventType != TraceOpen || e.PID != uint32(os.Getpid()) {
			continue
		}
		if accept(unix.ByteSliceToString(e.Filename[:])) {
			return e, passed, nil
		}
		passed++
	}
}

// traceObjectCollection loads wafio_trace.o at its own sizes, ring included: the
// capped ring of packetObjectCollection holds two events.
func traceObjectCollection(t *testing.T) *cebpf.Collection {
	t.Helper()
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" {
		t.Skip("set WAFIO_TEST_BPF_DIR to compiled objects for kernel trace tests")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	spec, err := cebpf.LoadCollectionSpec(filepath.Join(dir, "wafio_trace.o"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range spec.Maps {
		m.Pinning = cebpf.PinNone
	}
	coll, err := cebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(coll.Close)
	return coll
}

// drainEvents discards what the ring holds now.
func drainEvents(events *ringbuf.Reader) {
	events.SetDeadline(time.Now().Add(100 * time.Millisecond))
	for {
		if _, err := events.Read(); err != nil {
			return
		}
	}
}

// tracepointLink returns a function that attaches the trace program of a
// syscall tracepoint.
func tracepointLink(coll *cebpf.Collection, name string) func() (link.Link, error) {
	return func() (link.Link, error) {
		return link.Tracepoint("syscalls", name, coll.Programs["trace_"+name], nil)
	}
}
