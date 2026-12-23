//go:build linux

package ebpf

import (
	"bytes"
	"errors"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// startSleeper spawns a child of this test only; nothing else is targeted.
func startSleeper(t *testing.T) (*exec.Cmd, uint64) {
	t.Helper()
	if !pidfdSupported() {
		t.Skip("pidfd_open/pidfd_send_signal unavailable on this kernel")
	}
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(child.Process.Pid) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	ticks, err := parseProcStatStartTicks(stat)
	if err != nil {
		t.Fatal(err)
	}
	// Any ns inside the observed tick is a valid event identity.
	return child, ticks * (1_000_000_000 / userHZ)
}

func TestKillVerifiedPidfdRefusesMismatchedIdentity(t *testing.T) {
	child, startNs := startSleeper(t)
	err := killVerifiedPidfd(uint32(child.Process.Pid), startNs+uint64(time.Second))
	if !errors.Is(err, errPidfdFallback) {
		t.Fatalf("mismatched identity: want fallback error, got %v", err)
	}
	if err := child.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("child signalled despite identity mismatch: %v", err)
	}
	if err := killVerifiedPidfd(uint32(child.Process.Pid), 0); !errors.Is(err, errPidfdFallback) {
		t.Fatalf("missing identity: want fallback error, got %v", err)
	}
}

func TestKillVerifiedPidfdKillsExactProcess(t *testing.T) {
	child, startNs := startSleeper(t)
	if err := killVerifiedPidfd(uint32(child.Process.Pid), startNs); err != nil {
		t.Fatal(err)
	}
	err := child.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("child not terminated: %v", err)
	}
	if ws, ok := exit.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Fatalf("unexpected child exit: %v", err)
	}
	// The reaped PID is gone: no signal may be attempted by number, and the
	// error says the process exited (a denied chain step reads it as blocked).
	if err := killVerifiedPidfd(uint32(child.Process.Pid), startNs); !errors.Is(err, errProcessExited) {
		t.Fatalf("kill of a reaped process: want errProcessExited, got %v", err)
	}
}

// A kill that is refused again and again writes one line, so a policy that
// matches the journal daemon does not feed itself.
func TestRefusedKillLinesAreLimited(t *testing.T) {
	var out bytes.Buffer
	tm := NewTraceManager(TraceManagerConfig{}, log.New(&out, "", 0))
	for i := range 50 {
		evt := TraceEvent{PID: 300, ProcessStartNs: 7, TimestampNs: int64(i), Comm: "systemd-journal"}
		tm.deliverKill(&evt, 1, "journal daemon")
		tm.deliverKill(&evt, 2, "journal daemon")
		tm.logProcess(&evt, 3, "simulate (dry-run) pid=%d policy=%d would have been killed/alerted", evt.PID, 3)
	}
	if n := strings.Count(out.String(), "\n"); n != 3 {
		t.Fatalf("%d lines, want one per policy:\n%s", n, out.String())
	}
	// Another process, and a later one with the same PID, get their own line.
	for _, evt := range []TraceEvent{{PID: 301, ProcessStartNs: 7}, {PID: 300, ProcessStartNs: 8}} {
		tm.logProcess(&evt, 3, "simulate (dry-run) pid=%d policy=%d would have been killed/alerted", evt.PID, 3)
	}
	if n := strings.Count(out.String(), "\n"); n != 5 {
		t.Fatalf("%d lines, want one per process:\n%s", n, out.String())
	}
	if got := len(tm.GetEnforcementLog(0)); got != 100 {
		t.Fatalf("%d entries, want every refused kill", got)
	}
}
