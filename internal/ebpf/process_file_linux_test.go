//go:build linux

package ebpf

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Neither /proc itself nor a procfs that numbers processes otherwise serves as the agent's own.
func TestProcMountMustBeItsOwn(t *testing.T) {
	other := t.TempDir()
	if err := os.Symlink("1", filepath.Join(other, "self")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"/proc", other} {
		fd, err := unix.Open(dir, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := ownInstance(fd); err == nil {
			t.Errorf("%s passes as the agent's own", dir)
		}
		_ = unix.Close(fd)
	}
}

// The agent gets a /proc of its own, also with the capabilities of the shipped unit.
func TestKernelOwnProcMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if !ownProcMounted() {
		t.Fatal("no /proc of the agent's own")
	}
	if flags, err := unix.FcntlInt(uintptr(ownProc()), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("a program the agent starts gets it: flags %#x, %v", flags, err)
	}
	if _, err := ReadProcessFile(fmt.Sprintf("/proc/%d/stat", os.Getpid())); err != nil {
		t.Error(err)
	}
}
