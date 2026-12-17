package main

import (
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

const (
	libcPath   = "/usr/share/locale/en_US/LC_MESSAGES/libc.mo"
	shadowPath = "/etc/shadow"
	absentA    = "/tmp/wlab-absent-a"
	absentB    = "/tmp/wlab-absent-b"
)

// doOp runs the operation for slot i of the mix. Per 100 operations the share
// of traced events by severity matches the demo's: 70 info and noisy (opens
// and sockets), 14 info and not noisy, 5 low, 10 medium, 1 high.
func doOp(i uint64) error {
	switch k := i % 100; {
	case k < 62:
		return openClose(libcPath)
	case k < 70:
		return socketClose(false)
	case k < 72:
		return exec.Command("/bin/true").Run()
	case k < 78:
		return unix.Kill(os.Getpid(), 0)
	case k < 84:
		return pipeClose()
	case k < 87:
		_ = unix.Unlink(absentA)
		return nil
	case k < 89:
		_ = unix.Rename(absentA, absentB)
		return nil
	case k < 99 && k%2 == 0:
		return socketClose(true)
	case k < 99:
		_ = unix.Prctl(unix.PR_SET_SECCOMP, 0, 0, 0, 0) // mode 0 is refused, the call still traces
		return nil
	default:
		return openClose(shadowPath)
	}
}

func openClose(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// socketClose makes a UDP socket, connects it to a local DNS port when asked
// (a medium-severity connect) and closes it.
func socketClose(connect bool) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if connect {
		_ = unix.Connect(fd, &unix.SockaddrInet4{Port: 53, Addr: [4]byte{127, 0, 0, 1}})
	}
	return unix.Close(fd)
}

func pipeClose() error {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		return err
	}
	_ = unix.Close(p[0])
	return unix.Close(p[1])
}
