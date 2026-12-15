//go:build linux

package ebpf

import (
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// An exec event holds the arguments and nothing that follows their list in
// memory: there the environment of the process starts, which can hold secrets.
func TestKernelExecArgsEndWithTheList(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("attaching the exec programs needs root")
	}
	coll := packetObjectCollection(t, "wafio_trace.o")
	// struct trace_config: enabled, every event type, every severity, no PID filter.
	if err := coll.Maps["trace_config_map"].Update(uint32(0), [8]uint32{1, ^uint32(0)}, cebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sys_enter_execve", "sys_enter_execveat"} {
		l, err := link.Tracepoint("syscalls", name, coll.Programs["trace_"+name], nil)
		if err != nil {
			t.Skipf("cannot attach %s: %v", name, err)
		}
		t.Cleanup(func() { _ = l.Close() })
	}
	events, err := ringbuf.NewReader(coll.Maps["trace_events"])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = events.Close() })

	const secret = "SECRET=not-an-argument"
	long := strings.Repeat("x", 200)
	for _, tc := range []struct {
		name string
		argv []string // "" is the NULL that ends the list
		want string
	}{
		{"two-arguments", []string{"prog", "one", "two", "", secret, secret}, "one two"},
		{"no-argument", []string{"prog", "", secret, secret}, ""},
		{"empty-list", []string{"", secret, secret}, ""},
		{"long-argument", []string{"prog", long, "", secret}, long[:127]},
		{"all-slots", []string{"prog", "1", "2", "3", "4", "5", "6", "7", "8", "9", ""}, "1 2 3 4 5 6 7 8"},
	} {
		argv := make([]*byte, len(tc.argv))
		for i, a := range tc.argv {
			if a != "" {
				argv[i], _ = unix.BytePtrFromString(a)
			}
		}
		// The path does not exist, so the call fails and this process goes on.
		path := "/wafio-no-such-file/" + tc.name
		file, _ := unix.BytePtrFromString(path)
		list := unsafe.Pointer(&argv[0])
		for call, exec := range map[string]func() unix.Errno{
			"execve": func() unix.Errno {
				_, _, errno := unix.Syscall(unix.SYS_EXECVE, uintptr(unsafe.Pointer(file)), uintptr(list), 0)
				return errno
			},
			"execveat": func() unix.Errno {
				_, _, errno := unix.Syscall6(unix.SYS_EXECVEAT, ^uintptr(0), uintptr(unsafe.Pointer(file)), uintptr(list), 0, 0, 0)
				return errno
			},
		} {
			t.Run(tc.name+"/"+call, func(t *testing.T) {
				if errno := exec(); errno != unix.ENOENT {
					t.Fatalf("%s of a missing file: %v", call, errno)
				}
				events.SetDeadline(time.Now().Add(5 * time.Second))
				for {
					rec, err := events.Read()
					if err != nil {
						t.Fatalf("no event for %s: %v", path, err)
					}
					e, err := ParseRawTraceEvent(rec.RawSample)
					if err != nil || unix.ByteSliceToString(e.Filename[:]) != path {
						continue // another process of the machine
					}
					if got := argsString(e.Args[:]); got != tc.want {
						t.Fatalf("args = %q, want %q", got, tc.want)
					}
					return
				}
			})
		}
	}
}
