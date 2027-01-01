//go:build linux

package ebpf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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
	err := killVerifiedPidfd(uint32(child.Process.Pid), startNs+uint64(time.Second), nil)
	if !errors.Is(err, errPidfdFallback) {
		t.Fatalf("mismatched identity: want fallback error, got %v", err)
	}
	if err := child.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("child signalled despite identity mismatch: %v", err)
	}
	if err := killVerifiedPidfd(uint32(child.Process.Pid), 0, nil); !errors.Is(err, errPidfdFallback) {
		t.Fatalf("missing identity: want fallback error, got %v", err)
	}
}

func TestKillVerifiedPidfdKillsExactProcess(t *testing.T) {
	child, startNs := startSleeper(t)
	if err := killVerifiedPidfd(uint32(child.Process.Pid), startNs, nil); err != nil {
		t.Fatal(err)
	}
	// Until it is reaped it takes a signal, which is no kill of a running process.
	if !endsSoon(func() bool {
		return errors.Is(killVerifiedPidfd(uint32(child.Process.Pid), startNs, nil), errProcessExited)
	}) {
		t.Error("a process that has ended is killed again")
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
	if err := killVerifiedPidfd(uint32(child.Process.Pid), startNs, nil); !errors.Is(err, errProcessExited) {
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
		tm.deliverKill(&killOrder{evt: evt, policyID: 1}, "journal daemon")
		tm.deliverKill(&killOrder{evt: evt, policyID: 2}, "journal daemon")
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

// Without a mount of its own, a Kill of a process whose stat cannot be read yet waits
// beside the reader and is delivered once it can. Its further events add no wait, and
// past the limit of processes that wait a Kill is not taken for requested.
func TestKillWaitsBesideTheReaderForStat(t *testing.T) {
	prev := ownProc
	ownProc = func() int { return -1 }
	t.Cleanup(func() { ownProc = prev })
	child, startNs := startSleeper(t)
	held, err := os.Open(fmt.Sprintf("/proc/%d/stat", child.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Close() })
	signal.Ignore(syscall.SIGIO) // the holder is told of the other open
	t.Cleanup(func() { signal.Reset(syscall.SIGIO) })
	if _, err := unix.FcntlInt(held.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		t.Skip("no leases here:", err)
	}

	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	tm.pidfdOK = true
	if err := tm.ReplacePolicies([]EnforcementPolicy{killPolicy()}); err != nil {
		t.Fatal(err)
	}
	evt := TraceEvent{PID: uint32(child.Process.Pid), ProcessStartNs: startNs}
	kill := func(evt TraceEvent) string {
		o := killOrder{evt: evt, policyID: 1, policy: tm.policyEngine.version(1)}
		tm.deliverKill(&o, "")
		return o.evt.SignalOutcome
	}
	begin := time.Now()
	for range 3 {
		if outcome := kill(evt); outcome != "requested" {
			t.Fatalf("outcome %q", outcome)
		}
	}
	if took := time.Since(begin); took > 5*time.Second {
		t.Fatalf("asked for in %s", took)
	}
	tm.heldMu.Lock()
	waiting := len(tm.held[procKey{evt.PID, evt.ProcessStartNs}])
	for i := range uint32(maxHeldKills) {
		tm.held[procKey{pid: 1<<30 + i}] = []killOrder{{}}
	}
	tm.heldMu.Unlock()
	if waiting != 1 {
		t.Errorf("%d kills of one policy wait", waiting)
	}
	other := evt
	other.ProcessStartNs++ // the stat of another process that cannot be read
	if outcome := kill(other); outcome != "failed" {
		t.Errorf("past the limit: outcome %q", outcome)
	}
	if _, err := unix.FcntlInt(held.Fd(), unix.F_SETLEASE, unix.F_UNLCK); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = child.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("not killed once its stat could be read")
	}
	if status, _ := child.ProcessState.Sys().(syscall.WaitStatus); status.Signal() != syscall.SIGKILL {
		t.Errorf("ended with %v", child.ProcessState)
	}
	if !endsSoon(func() bool { return waitingKills(tm) == maxHeldKills }) {
		t.Error("its place is not free")
	}
}
