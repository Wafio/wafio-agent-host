package ebpf

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const leaseHelperEnv = "WAFIO_LEASE_HELPER"

const leasedFiles = "comm,stat,status,environ,maps,cgroup,mountinfo"

// TestLeaseHolderHelper holds write leases on the files /proc has of itself, opens the
// file it is told to when a line comes in, and stays. As "opens" it goes on opening the
// file, as "renew" it also gives each lease up for a new one when it is to end, and as
// "silent" it makes no call for longer than a second and then opens another file.
func TestLeaseHolderHelper(t *testing.T) {
	how, file, ok := strings.Cut(os.Getenv(leaseHelperEnv), " ")
	if !ok {
		t.Skip("runs as the child of the lease tests")
	}
	renew := how == "renew"
	signal.Ignore(unix.SIGIO)
	var fds []uintptr
	for _, name := range strings.Split(leasedFiles, ",") {
		fd, err := unix.Open("/proc/self/"+name, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
			fmt.Printf("LEASE-REFUSED %s: %v\n", name, err)
			continue
		}
		fds = append(fds, uintptr(fd))
	}
	go func() {
		for {
			for _, fd := range fds {
				if held, _ := unix.FcntlInt(fd, unix.F_GETLEASE, 0); held != unix.F_WRLCK {
					if renew {
						_, _ = unix.FcntlInt(fd, unix.F_SETLEASE, unix.F_UNLCK)
					}
					_, _ = unix.FcntlInt(fd, unix.F_SETLEASE, unix.F_WRLCK)
				}
			}
			if !renew {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	fmt.Printf("LEASED %d\n", len(fds))
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	for {
		if fd, err := unix.Open(file, unix.O_RDONLY, 0); err == nil {
			_ = unix.Close(fd)
		}
		switch how {
		case "hold":
			time.Sleep(time.Hour)
		case "silent":
			if file != "/dev/null" {
				time.Sleep(1500 * time.Millisecond)
			}
			file = "/dev/null"
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type leaseHolder struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	exited chan time.Time
}

// holdLeases runs a process of the user nobody that holds the leases (TestLeaseHolderHelper).
// open is what it opens when told to.
func holdLeases(t *testing.T, how, open string) *leaseHolder {
	t.Helper()
	cmd := exec.Command(testBinary(t), "-test.run=^TestLeaseHolderHelper$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), leaseHelperEnv+"="+how+" "+open)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &leaseHolder{cmd, stdin, make(chan time.Time, 1)}
	lines := bufio.NewScanner(stdout)
	for lines.Scan() {
		if strings.HasPrefix(lines.Text(), "LEASE") {
			t.Logf("holder %d: %s", cmd.Process.Pid, lines.Text())
		}
		if strings.HasPrefix(lines.Text(), "LEASED ") {
			break
		}
	}
	go func() {
		_, _ = io.Copy(io.Discard, stdout)
		_ = cmd.Wait()
		h.exited <- time.Now()
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		select {
		case at := <-h.exited:
			h.exited <- at
		case <-time.After(time.Minute):
		}
	})
	return h
}

// heldLab is openedFileLab with a holder that was started before the agent.
func heldLab(t *testing.T, how string, holder **leaseHolder) (*TraceManager, string) {
	t.Helper()
	return openedFileLab(t, TraceManagerConfig{}, func(dir string) {
		// The holder and the other processes run as nobody.
		if err := errors.Join(os.Chmod(filepath.Dir(dir), 0o755), os.Chmod(dir, 0o755)); err != nil {
			t.Fatal(err)
		}
		*holder = holdLeases(t, how, filepath.Join(dir, "watched", "f"))
	})
}

// killedTogether has the holder and then another process open the watched file and gives
// the times until each has ended.
func killedTogether(t *testing.T, tm *TraceManager, dir string, h *leaseHolder) (holder, other time.Duration) {
	t.Helper()
	if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 7, Name: "watched", Enabled: true, Action: "kill", KillAcknowledged: true,
		EventTypes: []string{"openat"}, MatchFilename: filepath.Join(dir, "watched") + "/"}}); err != nil {
		t.Fatal(err)
	}
	victim := exec.Command("/bin/busybox", "sh", "-c", `read x; exec 3<"$0"; read y`, filepath.Join(dir, "watched", "f"))
	victim.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	stdin, err := victim.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = victim.Process.Kill(); _, _ = victim.Process.Wait() })
	start := time.Now()
	if _, err := io.WriteString(h.stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the holder's event is ahead
	if _, err := io.WriteString(stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	ended := make(chan time.Duration, 1)
	go func() {
		_ = victim.Wait()
		ended <- time.Since(start)
	}()
	for exited := h.exited; holder == 0 || other == 0; {
		select {
		case other = <-ended:
		case at := <-exited:
			h.exited <- at // for the cleanup
			holder, exited = at.Sub(start), nil
		case <-time.After(3 * time.Minute):
			t.Fatalf("after 3 minutes: holder %v, other %v", holder, other)
		}
	}
	time.Sleep(200 * time.Millisecond) // the outcome of a request to the kernel is read
	killed := map[uint32]bool{}
	for _, e := range tm.GetEnforcementLog(100) {
		t.Logf("log: pid=%d success=%v reason=%q", e.Event.PID, e.Success, e.FailureReason)
		killed[e.Event.PID] = killed[e.Event.PID] || e.Success
	}
	if !killed[uint32(h.cmd.Process.Pid)] || !killed[uint32(victim.Process.Pid)] {
		t.Error("a kill is not in the log as accepted")
	}
	return holder, other
}

// The agent starts, reads a process's files and delivers a Kill at once, whatever the
// process holds on them.
func TestKernelProcessFilesHeld(t *testing.T) {
	var h *leaseHolder
	started := time.Now()
	tm, dir := heldLab(t, "renew", &h)
	if took := time.Since(started); took > 20*time.Second {
		t.Errorf("the agent started in %v", took)
	}
	for _, name := range strings.Split(leasedFiles, ",") {
		begin := time.Now()
		data, err := ReadProcessFile(procDir("/proc", uint32(h.cmd.Process.Pid)) + "/" + name)
		if took := time.Since(begin); err != nil || len(data) == 0 || took > 2*time.Second {
			t.Errorf("%s: %d bytes after %v: %v", name, len(data), took, err)
		}
	}
	holder, other := killedTogether(t, tm, dir, h)
	t.Logf("killed after %v, the other process after %v", holder, other)
	if holder > 5*time.Second || other > 5*time.Second {
		t.Errorf("killed after %v and %v", holder, other)
	}
	if !tm.Status().ProcOwnMount {
		t.Error("no /proc of the agent's own")
	}
}

// Without a /proc of its own the agent still does not wait: the Kill of the process that
// holds its files comes when the kernel ends the leases or at its next traced call, and the
// other Kills at once.
func TestKernelKillWithoutOwnProc(t *testing.T) {
	const breakTime = "/proc/sys/fs/lease-break-time"
	before, err := os.ReadFile(breakTime)
	if err != nil {
		t.Skip(err)
	}
	prev := ownProc
	ownProc = func() int { return -1 }
	t.Cleanup(func() { ownProc = prev }) // after the agent has stopped
	if os.Geteuid() == 0 {
		if err := os.WriteFile(breakTime, []byte("10"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.WriteFile(breakTime, before, 0) })
	}
	for how, most := range map[string]time.Duration{"hold": 40 * time.Second, "opens": 5 * time.Second, "silent": 5 * time.Second, "renew": 5 * time.Second} {
		t.Run(how, func(t *testing.T) {
			var h *leaseHolder
			tm, dir := heldLab(t, how, &h)
			holder, other := killedTogether(t, tm, dir, h)
			t.Logf("killed after %v, the other process after %v", holder, other)
			if holder > most || other > 5*time.Second {
				t.Errorf("killed after %v and %v", holder, other)
			}
			if tm.Status().ProcOwnMount {
				t.Error("the status says it has a /proc of its own")
			}
		})
	}
}

// leaseOnStat takes a write lease on the stat of a process of the same user, until the end of the
// test or the call of the function it returns.
func leaseOnStat(t *testing.T, pid int) (release func()) {
	t.Helper()
	held, err := os.Open(procDir("/proc", uint32(pid)) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Close() })
	signal.Ignore(unix.SIGIO) // the holder is told of the other open
	t.Cleanup(func() { signal.Reset(unix.SIGIO) })
	if _, err := unix.FcntlInt(held.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		t.Skip("no leases here:", err)
	}
	// The files of a process that has ended are root's, and only the owner ends a lease this way.
	return func() { _, _ = unix.FcntlInt(held.Fd(), unix.F_SETLEASE, unix.F_UNLCK) }
}

// heldKill is a manager without a /proc of its own, and a Kill it has not delivered yet of a
// process whose stat another one keeps from being read.
func heldKill(t *testing.T, prepare func(*testing.T, *TraceManager)) (tm *TraceManager, child *exec.Cmd, o killOrder, release func()) {
	t.Helper()
	prev := ownProc
	ownProc = func() int { return -1 }
	t.Cleanup(func() { ownProc = prev })
	child, startNs := startSleeper(t)
	release = leaseOnStat(t, child.Process.Pid)
	tm = NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	tm.pidfdOK = true
	prepare(t, tm)
	second := killPolicy()
	second.ID = 2
	if err := tm.ReplacePolicies([]EnforcementPolicy{killPolicy(), second}); err != nil {
		t.Fatal(err)
	}
	now, err := monotonicNow()
	if err != nil {
		t.Fatal(err)
	}
	o = killOrder{policyID: 1, policy: tm.policyEngine.version(1), evt: TraceEvent{PID: uint32(child.Process.Pid),
		ProcessStartNs: startNs, MonotonicNs: now, TimestampNs: 1, PolicyID: 1}}
	return tm, child, o, release
}

// endsSoon waits for ok, for 5 seconds at most.
func endsSoon(ok func() bool) bool {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return true
		}
	}
	return ok()
}

func waitingKills(tm *TraceManager) int {
	tm.heldMu.Lock()
	defer tm.heldMu.Unlock()
	return len(tm.held)
}

// The kernel has room for 4096 requests, and 3840 processes may wait: a kill past them still gets one.
func TestKillsThatWaitLeaveRoom(t *testing.T) {
	for others, waits := range map[int]bool{3839: true, 3840: false} {
		t.Run(fmt.Sprint(others), func(t *testing.T) {
			tm, child, o, _ := heldKill(t, func(_ *testing.T, tm *TraceManager) {
				tm.held = make(map[procKey][]killOrder)
				for i := range uint32(others) {
					tm.held[procKey{pid: 1<<30 + i}] = []killOrder{{}}
				}
			})
			if got := tm.killWhenReadable(o); got != waits {
				t.Errorf("waits %v, want %v", got, waits)
			}
			_ = child.Process.Kill()
			if !endsSoon(func() bool { return waitingKills(tm) == others }) {
				t.Error("its place is not free")
			}
		})
	}
}

// The place of a waiting Kill is free once its process has ended, reaped or not, or its policy
// kills no more, though the stat still cannot be read.
func TestWaitingKillEndsWithItsProcessOrPolicy(t *testing.T) {
	for name, end := range map[string]func(*TraceManager, *exec.Cmd) error{
		"ended":       func(_ *TraceManager, c *exec.Cmd) error { return c.Process.Kill() },
		"reaped":      func(_ *TraceManager, c *exec.Cmd) error { _ = c.Process.Kill(); _ = c.Wait(); return nil },
		"policy gone": func(tm *TraceManager, _ *exec.Cmd) error { return tm.ReplacePolicies(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			tm, child, o, release := heldKill(t, func(*testing.T, *TraceManager) {})
			tm.deliverKill(&o, "")
			if o.evt.SignalOutcome != "requested" || waitingKills(tm) != 1 {
				t.Fatalf("outcome %q, %d kills wait", o.evt.SignalOutcome, waitingKills(tm))
			}
			if err := end(tm, child); err != nil {
				t.Fatal(err)
			}
			if !endsSoon(func() bool { return waitingKills(tm) == 0 }) {
				t.Error("it still waits")
			}
			release()
			if !endsSoon(func() bool { return len(tm.GetEnforcementLog(0)) > 0 }) {
				t.Fatal("no outcome")
			}
			if entries := tm.GetEnforcementLog(0); len(entries) != 1 || entries[0].Success {
				t.Errorf("log %+v", entries)
			}
		})
	}
}

// However many kills wait, one more waits with them until it can be delivered.
func TestKillWaitsBesideManyOthers(t *testing.T) {
	tm, child, o, release := heldKill(t, func(_ *testing.T, tm *TraceManager) {
		tm.held = make(map[procKey][]killOrder)
		for i := range uint32(1000) {
			tm.held[procKey{pid: 1<<30 + i}] = []killOrder{{}}
		}
	})
	tm.deliverKill(&o, "")
	if o.evt.SignalOutcome != "requested" {
		t.Fatalf("outcome %q", o.evt.SignalOutcome)
	}
	release()
	ended := make(chan struct{})
	go func() { _ = child.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("not killed once its stat could be read")
	}
	if !endsSoon(func() bool { return waitingKills(tm) == 1000 }) {
		t.Error("its place is not free")
	}
}

// Events of a process from before its kill are read after it. The kill of one policy is one entry,
// that of another policy another.
func TestOneKillIsOneEntry(t *testing.T) {
	child, startNs := startSleeper(t)
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	tm.pidfdOK = true
	second := killPolicy()
	second.ID = 2
	if err := tm.ReplacePolicies([]EnforcementPolicy{killPolicy(), second}); err != nil {
		t.Fatal(err)
	}
	kill := func(id uint32, at int64) string {
		o := killOrder{policyID: id, policy: tm.policyEngine.version(id),
			evt: TraceEvent{PID: uint32(child.Process.Pid), ProcessStartNs: startNs, TimestampNs: at, PolicyID: id}}
		tm.deliverKill(&o, "")
		return o.evt.SignalOutcome
	}
	for at := range int64(3) {
		if outcome := kill(1, at+1); outcome != "accepted" {
			t.Errorf("event %d: outcome %q", at+1, outcome)
		}
		if at == 1 {
			_ = child.Wait()
		}
	}
	if entries := tm.GetEnforcementLog(0); len(entries) != 1 || !entries[0].Success {
		t.Errorf("log %+v", entries)
	}
	kill(2, 4)
	if entries := tm.GetEnforcementLog(0); len(entries) != 2 {
		t.Errorf("with another policy: log %+v", entries)
	}
}

// The start time decides also with a stat that was opened before: another process that got the
// number is not killed.
func TestKillWithAnOpenStatNeedsTheStartTime(t *testing.T) {
	child, startNs := startSleeper(t)
	stat, err := os.Open(procDir("/proc", uint32(child.Process.Pid)) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stat.Close() }()
	if err := killVerifiedPidfd(uint32(child.Process.Pid), startNs+uint64(time.Second), stat); !errors.Is(err, errPidfdFallback) {
		t.Fatalf("killed, or %v", err)
	}
	if err := killVerifiedPidfd(uint32(child.Process.Pid), startNs, stat); err != nil {
		t.Fatal(err)
	}
}

// The kernel's request for a waiting Kill lasts as long as the wait and has one outcome.
func TestKernelRequestOfAWaitingKill(t *testing.T) {
	requests := func(t *testing.T, tm *TraceManager) {
		tm.deferredEvents, tm.deferredPrograms = map[uint32]TraceEvent{}, map[uint32]*Program{}
		var err error
		if tm.deferredMap, err = ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 40, MaxEntries: 4}); err != nil {
			t.Skip(err)
		}
	}
	for name, c := range map[string]struct {
		end    func(t *testing.T, tm *TraceManager, o killOrder, child *exec.Cmd, release func())
		killed bool
	}{
		"the agent kills first": {func(_ *testing.T, _ *TraceManager, _ killOrder, child *exec.Cmd, release func()) {
			release()
			_ = child.Wait()
		}, true},
		"the kernel kills first and nobody reaps": {func(t *testing.T, tm *TraceManager, o killOrder, child *exec.Cmd, release func()) {
			var request deferredSignal
			if err := tm.deferredMap.Lookup(o.evt.PID, &request); err != nil {
				t.Fatal(err)
			}
			request.State, request.Result = 2, 0
			if err := errors.Join(tm.deferredMap.Update(o.evt.PID, request, ebpf.UpdateExist), child.Process.Kill()); err != nil {
				t.Fatal(err)
			}
			tm.collectDeferredSignals()
			_ = tm.DrainEnforcementLog(0)
			release()
		}, true},
		"the kernel is refused and the agent kills": {func(t *testing.T, tm *TraceManager, o killOrder, child *exec.Cmd, release func()) {
			var request deferredSignal
			if err := tm.deferredMap.Lookup(o.evt.PID, &request); err != nil {
				t.Fatal(err)
			}
			request.State, request.Result = 2, -1
			if err := tm.deferredMap.Update(o.evt.PID, request, ebpf.UpdateExist); err != nil {
				t.Fatal(err)
			}
			tm.collectDeferredSignals()
			release()
			_ = child.Wait()
		}, true},
		"the process ends": {func(t *testing.T, _ *TraceManager, _ killOrder, child *exec.Cmd, _ func()) {
			if err := child.Process.Kill(); err != nil {
				t.Fatal(err)
			}
		}, false},
		"the policy goes": {func(t *testing.T, tm *TraceManager, _ killOrder, _ *exec.Cmd, _ func()) {
			if err := tm.ReplacePolicies(nil); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			tm, child, o, release := heldKill(t, requests)
			t.Cleanup(func() { _ = tm.deferredMap.Close() })
			tm.deliverKill(&o, "")
			second := killOrder{policyID: 2, policy: tm.policyEngine.version(2), evt: o.evt}
			second.evt.PolicyID, second.evt.TimestampNs = 2, 2
			tm.deliverKill(&second, "") // one request and one outcome serve both
			time.Sleep(1200 * time.Millisecond)
			tm.collectDeferredSignals()
			tm.deferredMu.Lock()
			open := len(tm.deferredEvents)
			tm.deferredMu.Unlock()
			if o.evt.SignalOutcome != "requested" || open != 1 {
				t.Fatalf("outcome %q, %d requests after more than a second", o.evt.SignalOutcome, open)
			}
			other := o.evt
			other.ProcessStartNs++
			tm.killedMeanwhile(&other, 1) // a process that had the number before
			tm.expireRequest(procKey{other.PID, other.ProcessStartNs})
			var request deferredSignal
			now, err := monotonicNow()
			if err := errors.Join(err, tm.deferredMap.Lookup(o.evt.PID, &request)); err != nil || request.ExpiresNs <= now {
				t.Errorf("the request ended with that of another process: %v, %+v", err, request)
			}
			c.end(t, tm, o, child, release)
			if !endsSoon(func() bool { return waitingKills(tm) == 0 }) {
				t.Error("it still waits")
			}
			if !endsSoon(func() bool {
				tm.collectDeferredSignals()
				tm.deferredMu.Lock()
				defer tm.deferredMu.Unlock()
				return len(tm.deferredEvents) == 0
			}) {
				t.Error("the request is still open")
			}
			entries := tm.GetEnforcementLog(0)
			if len(entries) != 1 || entries[0].Success != c.killed {
				t.Errorf("log %+v", entries)
			}
		})
	}
}
