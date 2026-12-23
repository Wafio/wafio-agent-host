package ebpf

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// hangingEnviron makes the environ of pid in the fake proc a pipe nobody
// writes to, as a read that waits on the process does. The returned function
// lets every read finish, waiting or not yet started.
func hangingEnviron(t *testing.T, proc string, pid uint32) func() {
	t.Helper()
	path := filepath.Join(proc, strconv.FormatUint(uint64(pid), 10), "environ")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		// A writer wakes every read that waits, and later reads find an empty
		// file. Opening to read and write never blocks on a pipe.
		pipe, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pipe.Close() }()
		if err := os.WriteFile(path+".empty", nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".empty", path); err != nil {
			t.Fatal(err)
		}
	}
}

// within runs f and fails when it does not return: the fake environ would hold
// it for ever.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s waits for the process", what)
	}
}

// The environment is read only where it can change the answer: a user's process
// that fails another check is judged without it.
func TestEnvironIsNotReadForAProcessRefusedAnyway(t *testing.T) {
	sshd := hostDaemon("/usr/sbin/sshd", "sshd", 500)
	sshd.uid = "1000"
	proc := fakeProc(t, map[uint32]fakeProcEntry{4242: sshd})
	hangingEnviron(t, proc, 4242)
	s := NewProtectedProcessSet(nil, nil)
	within(t, "the check", func() {
		if reason := s.protectedPIDReason(proc, 4242, os.Getpid(), ""); reason != "" {
			t.Errorf("a user's sshd is protected: %s", reason)
		}
	})
}

// A ring reader never waits for the files of the process it judges.
func TestUserspaceKillDoesNotWaitForTheProcess(t *testing.T) {
	proc := fakeProc(t, map[uint32]fakeProcEntry{
		4242: hostDaemon("/usr/sbin/sshd", "sshd", 500),
		4243: {exe: "/usr/bin/curl", comm: "curl", uid: "1000"},
	})
	release := hangingEnviron(t, proc, 4242)
	tm := &TraceManager{
		procRoot:     proc,
		log:          log.New(io.Discard, "", 0),
		policyEngine: NewPolicyEngine(),
		protected:    NewProtectedProcessSet(nil, nil),
	}
	reasons := func(pid uint32) string {
		for _, e := range tm.policyEngine.GetEnforcementLog(0) {
			if e.Event.PID == pid {
				return e.FailureReason
			}
		}
		return ""
	}

	evt := TraceEvent{PID: 4242, TimestampNs: 1}
	within(t, "the kill", func() { tm.userspaceKill(&evt, 1) })
	if evt.SignalOutcome != "requested" {
		t.Fatalf("outcome %q while the check waits, want requested", evt.SignalOutcome)
	}
	within(t, "the arm", func() {
		if tm.unprotected(&evt) {
			t.Error("a process whose check does not answer counts as unprotected")
		}
	})
	// A process that names no protected binary is judged and signalled at once.
	other := TraceEvent{PID: 4243, TimestampNs: 2}
	within(t, "the other kill", func() { tm.userspaceKill(&other, 1) })
	if other.SignalOutcome != "failed" || !strings.Contains(reasons(4243), "deferred termination unsupported") {
		t.Fatalf("outcome %q (%q), want the signal to have been tried", other.SignalOutcome, reasons(4243))
	}
	if !tm.unprotected(&other) {
		t.Error("curl is protected")
	}

	release()
	for deadline := time.Now().Add(10 * time.Second); reasons(4242) == ""; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no outcome once the check answered")
		}
	}
	if !strings.Contains(reasons(4242), "protected") {
		t.Fatalf("outcome %q, want the refusal of a protected process", reasons(4242))
	}
	// The arm's check still runs beside the test and reads hostExeCheck, which
	// the cleanup of fakeProc puts back.
	for deadline := time.Now().Add(10 * time.Second); running(&tm.checks) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a check is still running")
		}
	}
}

func running(c *boundedChecks) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}
