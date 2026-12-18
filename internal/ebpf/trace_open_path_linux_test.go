//go:build linux

package ebpf

import (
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

// A path on a page the thread never touched is not mapped when the entry probe
// runs, and the helper that reads it cannot fault a page in. The open still
// has to arrive with its path: the exit probe reads it again, after the
// syscall mapped the page. Each case maps a fresh file page, never reads it,
// and opens the path stored on it, as a freshly forked child does with a
// string in its binary.
func TestKernelOpenPathOnUntouchedPage(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("attaching the open programs needs root")
	}
	coll := traceObjectCollection(t)
	// struct trace_config: enabled, open events only, every severity, no PID filter.
	if err := coll.Maps["trace_config_map"].Update(uint32(0), [8]uint32{1, 1 << (TraceOpen - 1)}, cebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	if err := coll.Maps["trace_open_ctl"].Put(uint32(0), traceOpenCtl{Defer: 1}); err != nil {
		t.Fatal(err)
	}
	events, err := ringbuf.NewReader(coll.Maps["trace_events"])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = events.Close() })

	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cwd := unix.AT_FDCWD

	for _, tc := range []struct {
		name  string
		entry func() (link.Link, error)
		exit  string
		path  string
		open  func(path uintptr) (uintptr, unix.Errno)
		want  uint32 // severity, 0 for any
	}{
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
			// The page holds the path and nothing else. Nothing reads it before
			// the open: a mapping starts with no page table entry.
			page := make([]byte, unix.Getpagesize())
			copy(page, tc.path)
			file := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-"))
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

			// Whatever this process opened while the probes attached is not the open
			// under test, and the ring should hold only that one.
			drainEvents(events)

			fd, errno := tc.open(uintptr(unsafe.Pointer(&mapping[0])))
			if errno == 0 {
				_ = unix.Close(int(fd))
			}

			events.SetDeadline(time.Now().Add(2 * time.Second))
			pathless := 0
			for {
				rec, err := events.Read()
				if err != nil {
					t.Fatalf("no open event carried %q (%d open events of this process had no path): %v", tc.path, pathless, err)
				}
				e, err := ParseRawTraceEvent(rec.RawSample)
				if err != nil || e.EventType != TraceOpen || e.PID != uint32(os.Getpid()) {
					continue
				}
				got := unix.ByteSliceToString(e.Filename[:])
				if got == "" {
					pathless++
					continue
				}
				if got != tc.path {
					continue
				}
				if e.ProcFlags&traceEvtOpenResult == 0 || (errno == 0) != (e.RetVal >= 0) {
					t.Errorf("result of the open: flags %#x, ret %d, errno %v", e.ProcFlags, e.RetVal, errno)
				}
				if tc.want != 0 && e.Severity != tc.want {
					t.Errorf("severity %d, want %d", e.Severity, tc.want)
				}
				if e.Aux != 0 {
					t.Errorf("the wait left aux %d in the event", e.Aux)
				}
				return
			}
		})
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
