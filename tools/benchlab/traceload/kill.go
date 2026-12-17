package main

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wafio/wafio-agent-host/internal/benchlab/clock"
	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
)

const (
	killTimeout = 2 * time.Second
	shmPath     = "/tmp/wlab-kill-t0"
	killUser    = "userspace"
	killKernel  = "kernel"
)

// runKill starts n children one after another. Each writes the time into a
// shared page and makes the call a Kill policy matches; the parent takes the
// time its pidfd reports the death. The span is the trigger to the death, with
// the parent's wake-up included.
func runKill(kind string, n int, gap time.Duration) (lab.Latency, error) {
	if kind != killUser && kind != killKernel {
		return lab.Latency{}, fmt.Errorf("kill kind %q: want %s or %s", kind, killUser, killKernel)
	}
	mem, err := mapShared(n)
	if err != nil {
		return lab.Latency{}, err
	}
	defer func() { _ = unix.Munmap(mem) }()
	self, err := os.Executable()
	if err != nil {
		return lab.Latency{}, err
	}
	var spans []int64
	failed := 0
	var first error
	for i := range n {
		t1, err := killOne(self, kind, i)
		if err != nil {
			failed++
			first = cmp.Or(first, err)
			continue
		}
		spans = append(spans, t1-int64(binary.NativeEndian.Uint64(mem[i*8:])))
		time.Sleep(gap)
	}
	out := lab.Summarize(spans, failed)
	if first != nil {
		out.FirstError = first.Error()
	}
	return out, nil
}

func mapShared(n int) ([]byte, error) {
	f, err := os.OpenFile(shmPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	size := (n*8 + 4095) &^ 4095
	if err := f.Truncate(int64(size)); err != nil {
		return nil, err
	}
	return unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
}

// killOne runs one child and returns the monotonic time its death was seen.
func killOne(self, kind string, slot int) (int64, error) {
	cmd := exec.Command(self, "child", "-kind", kind, "-slot", fmt.Sprint(slot))
	in, err := cmd.StdinPipe()
	if err != nil {
		return 0, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	reaped := false
	defer func() {
		if !reaped {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	if _, err := bufio.NewReader(out).ReadString('\n'); err != nil {
		return 0, fmt.Errorf("child not ready: %w", err)
	}
	pidfd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(pidfd) }()
	if _, err := fmt.Fprintln(in, "go"); err != nil {
		return 0, err
	}
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, int(killTimeout.Milliseconds()))
	t1 := clock.Now()
	if err != nil || n == 0 {
		return 0, errors.New("the child was not killed in time")
	}
	reaped = true
	_ = cmd.Wait()
	st, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !st.Signaled() || st.Signal() != syscall.SIGKILL {
		return 0, errors.New("the child did not die of SIGKILL")
	}
	return t1, nil
}

// runChild is the process the policy should kill: it writes the time into its
// slot of the shared page, then makes the triggering call.
func runChild(kind string, slot int) error {
	f, err := os.OpenFile(shmPath, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	mem, err := unix.Mmap(int(f.Fd()), 0, (slot*8+8+4095)&^4095, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	fmt.Println("ready")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		return err
	}
	binary.NativeEndian.PutUint64(mem[slot*8:], uint64(clock.Now()))
	if kind == killUser {
		_, _ = unix.Open(lab.KillTriggerPath, unix.O_RDONLY, 0)
	} else {
		_, _ = unix.MemfdCreate("wlab", 0)
	}
	time.Sleep(2 * killTimeout)
	return nil
}
