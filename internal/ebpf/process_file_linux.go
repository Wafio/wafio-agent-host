package ebpf

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// The files of a process under /proc are read through a mount of procfs that is the agent's
// alone (Linux 5.8): it is mounted nowhere, so nothing else can open its files and a read
// never waits for the process or its user.
var ownProc = sync.OnceValue(func() int {
	fd, err := mountProc()
	if err != nil {
		if os.Geteuid() == 0 {
			log.Printf("no /proc of the agent's own (%v): a Kill can wait until the files of its process are readable", err)
		}
		return -1
	}
	return fd
})

// ownProcMounted reports whether process files are read through the agent's own mount.
func ownProcMounted() bool { return ownProc() >= 0 }

func mountProc() (int, error) {
	config, err := unix.Fsopen("proc", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return -1, fmt.Errorf("fsopen: %w", err)
	}
	defer func() { _ = unix.Close(config) }() // the mount stands without it
	if err := unix.FsconfigCreate(config); err != nil {
		return -1, fmt.Errorf("fsconfig: %w", err)
	}
	root, err := unix.Fsmount(config, unix.FSMOUNT_CLOEXEC, unix.MOUNT_ATTR_RDONLY|unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV|unix.MOUNT_ATTR_NOEXEC)
	if err != nil {
		return -1, fmt.Errorf("fsmount: %w", err)
	}
	if err := ownInstance(root); err != nil {
		_ = unix.Close(root)
		return -1, err
	}
	return root, nil
}

// ownInstance checks that the procfs at root has files of its own, which before Linux 5.8
// no other mount of the same PID namespace had, and numbers the processes as /proc does.
func ownInstance(root int) error {
	var own, host unix.Stat_t
	if err := errors.Join(unix.Fstat(root, &own), unix.Stat("/proc", &host)); err != nil {
		return err
	}
	if own.Dev == host.Dev {
		return errors.New("the kernel gives it the files of /proc")
	}
	var self [32]byte
	n, err := unix.Readlinkat(root, "self", self[:])
	if err != nil {
		return err
	}
	if link, err := os.Readlink("/proc/self"); err != nil || link != string(self[:n]) {
		return errors.New("/proc is of another PID namespace")
	}
	return nil
}

// OpenProcessFile opens a file of /proc/<pid> or of a cgroup for reading. The open fails with
// EAGAIN where it would have to wait, which it never does through the agent's own mount.
func OpenProcessFile(path string) (*os.File, error) {
	dir, name := unix.AT_FDCWD, path
	if rest, ok := strings.CutPrefix(path, "/proc/"); ok {
		pid, _, _ := strings.Cut(rest, "/")
		if _, err := strconv.ParseUint(pid, 10, 32); err == nil && ownProc() >= 0 {
			dir, name = ownProc(), rest
		}
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		_ = unix.Close(fd)
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// ReadProcessFile is os.ReadFile by way of OpenProcessFile.
func ReadProcessFile(path string) ([]byte, error) {
	f, err := OpenProcessFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // nothing was written
	return io.ReadAll(f)
}
