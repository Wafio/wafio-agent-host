//go:build linux

package ebpf

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// Signals are not sent in these tests: a kill that gets through ends with this.
const tried = "deferred termination unsupported"

// loadTest is a manager over a fake /proc in which the processes of pids run the
// host sshd as root, with Kill policy 1 in force.
func loadTest(t *testing.T, pids ...uint32) (tm *TraceManager, proc string) {
	t.Helper()
	entries := map[uint32]fakeProcEntry{}
	for _, pid := range pids {
		entries[pid] = hostDaemon("/usr/sbin/sshd", "sshd", 500)
	}
	proc = fakeProc(t, entries)
	tm = NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	tm.procRoot, tm.protected = proc, NewProtectedProcessSet(nil, nil)
	if err := tm.ReplacePolicies([]EnforcementPolicy{killPolicy()}); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	tm.stopped = stop
	// Before fakeProc puts hostExeCheck back.
	t.Cleanup(func() {
		close(stop)
		eventually(t, "every check ends", func() bool { return running(&tm.checks) == 0 && waits(tm) == 0 })
	})
	return tm, proc
}

func waits(tm *TraceManager) int {
	tm.loadMu.Lock()
	defer tm.loadMu.Unlock()
	return len(tm.loading)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("not in 10 s: %s", what)
		}
	}
}

// outcome is what the log says came of the newest kill of pid, "" while nothing has.
func outcome(tm *TraceManager, pid uint32) string {
	for _, e := range tm.policyEngine.GetEnforcementLog(0) {
		if e.Event.PID == pid {
			return e.FailureReason
		}
	}
	return ""
}

// kill has policy 1 match an event of pid that happened now.
func kill(tm *TraceManager, pid uint32) (evt TraceEvent) {
	now, _ := monotonicNow()
	evt = TraceEvent{PID: pid, EventName: "openat", Filename: "/srv/d/f", MonotonicNs: now, TimestampNs: int64(now)}
	tm.policyEngine.Evaluate(evt)
	tm.userspaceKill(&evt, 1)
	return evt
}

const preload = "LD_PRELOAD=/tmp/x.so\x00"

// loadsCounted is how many loads the one waiting process was found in.
func loadsCounted(tm *TraceManager) (n int) {
	tm.loadMu.Lock()
	defer tm.loadMu.Unlock()
	for _, w := range tm.loading {
		n = w.loads
	}
	return n
}

// loadProgram gives pid the memory map of another program. As with the kernel's
// map, what was held of the one before reads empty.
func loadProgram(t *testing.T, root string, pid uint32) {
	t.Helper()
	maps := filepath.Join(procDir(root, pid), "maps")
	before, _ := os.OpenFile(maps, os.O_WRONLY, 0) // nil at the first
	defer func() { _ = before.Close() }()
	if err := os.WriteFile(maps+".new", []byte("400000-401000 r-xp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(maps+".new", maps); err != nil {
		t.Fatal(err)
	}
	if before != nil {
		if err := before.Truncate(0); err != nil {
			t.Fatal(err)
		}
	}
}

// However many programs are being loaded, their kills hold none of the checks,
// and another process is judged and killed at once.
func TestKillsWaitingForALoadHoldNoCheck(t *testing.T) {
	const bad = 500
	pids := []uint32{bad}
	for pid := range uint32(2 * maxChecks) {
		pids = append(pids, 1000+pid)
	}
	tm, proc := loadTest(t, pids...)
	stillLoading(t, proc, bad, preload)()
	var loaded []func()
	for _, pid := range pids[1:] {
		loaded = append(loaded, stillLoading(t, proc, pid, "A=1\x00"))
		if evt := kill(tm, pid); evt.SignalOutcome != "requested" {
			t.Fatalf("pid %d: outcome %q while it is loaded", pid, evt.SignalOutcome)
		}
	}
	eventually(t, "no check runs", func() bool { return running(&tm.checks) == 0 })
	kill(tm, bad)
	eventually(t, "the other process is answered", func() bool { return outcome(tm, bad) != "" })
	if got := outcome(tm, bad); !strings.Contains(got, tried) {
		t.Errorf("the other process: %q, want a kill", got)
	}
	// Every one of them is a daemon, once loaded.
	for _, done := range loaded {
		done()
	}
	for _, pid := range pids[1:] {
		eventually(t, "each daemon is refused", func() bool { return strings.Contains(outcome(tm, pid), "protected") })
	}
}

// One load is waited for, however many kills it gets and however long it takes.
// A process that ran between is in another load, and after a few it is killed as
// it is.
func TestKillOfAProcessThatRunsOneProgramAfterTheOther(t *testing.T) {
	t.Run("by its events", func(t *testing.T) {
		tm, proc := loadTest(t, 600)
		stillLoading(t, proc, 600, preload)
		early, _ := monotonicNow()
		kill(tm, 600)
		for range 10 { // made before the load was seen: all of one load
			evt := TraceEvent{PID: 600, MonotonicNs: early, TimestampNs: 1}
			tm.userspaceKill(&evt, 1)
		}
		for range maxLoadsWaited - 1 {
			time.Sleep(time.Millisecond)
			kill(tm, 600)
		}
		if got := outcome(tm, 600); got != "" {
			t.Fatalf("%q within %d loads", got, maxLoadsWaited)
		}
		time.Sleep(time.Millisecond)
		kill(tm, 600)
		eventually(t, "it is killed", func() bool { return strings.Contains(outcome(tm, 600), tried) })
	})
	t.Run("seen running between", func(t *testing.T) {
		tm, proc := loadTest(t, 600)
		loaded := stillLoading(t, proc, 600, preload)
		// Each check meets the next program being loaded.
		hostExeCheck = func(_, _, _ string, _ *exeWalk) (tri, string, os.FileInfo) {
			stillLoading(t, proc, 600, preload)
			return triYes, "", nil
		}
		kill(tm, 600)
		for i := 1; i <= maxLoadsWaited; i++ {
			eventually(t, "the load is counted", func() bool { return loadsCounted(tm) == i && running(&tm.checks) == 0 })
			loaded()
		}
		eventually(t, "it is killed", func() bool { return strings.Contains(outcome(tm, 600), tried) })
	})
	// Events made after the load that was found, and read during the next one,
	// are all of that next one.
	t.Run("by two events of one program", func(t *testing.T) {
		tm, proc := loadTest(t, 600)
		stillLoading(t, proc, 600, "A=1\x00")
		loadProgram(t, proc, 600)
		kill(tm, 600)
		time.Sleep(time.Millisecond)
		first, _ := monotonicNow()
		time.Sleep(time.Millisecond)
		second, _ := monotonicNow()
		loadProgram(t, proc, 600)
		for i, at := range []uint64{first, second, first, second} {
			evt := TraceEvent{PID: 600, MonotonicNs: at, TimestampNs: int64(i + 1)}
			tm.userspaceKill(&evt, 1)
		}
		time.Sleep(3 * identitySlowLoadWait)
		if n := loadsCounted(tm); n != 2 {
			t.Errorf("%d loads counted, want 2", n)
		}
	})
	// A program raises an event, then runs the next one: the event is read during that
	// load, and the memory map tells of the same load. It counts once, so a daemon that
	// starts through three programs is left alone.
	t.Run("by an event and the memory map", func(t *testing.T) {
		tm, proc := loadTest(t, 600)
		loaded := stillLoading(t, proc, 600, "A=1\x00")
		loadProgram(t, proc, 600)
		kill(tm, 600)
		for n := 2; n <= maxLoadsWaited; n++ {
			time.Sleep(3 * identitySlowLoadWait) // the load is held
			kill(tm, 600)
			loadProgram(t, proc, 600)
		}
		time.Sleep(3 * identitySlowLoadWait)
		if got, n := outcome(tm, 600), loadsCounted(tm); got != "" || n != maxLoadsWaited {
			t.Fatalf("%q after %d loads, %d counted", got, maxLoadsWaited, n)
		}
		loaded()
		eventually(t, "an outcome", func() bool { return outcome(tm, 600) != "" })
		if got := outcome(tm, 600); !strings.Contains(got, "protected system process") {
			t.Errorf("%q, want it refused as protected", got)
		}
	})
	t.Run("by the memory map it replaced", func(t *testing.T) {
		tm, proc := loadTest(t, 600)
		stillLoading(t, proc, 600, preload)
		loadProgram(t, proc, 600)
		kill(tm, 600)
		// Each load counts once, however many looks: one, then the next, as
		// behind systemd-executor.
		for n := 1; n <= 2; n++ {
			eventually(t, "the load is counted", func() bool { return loadsCounted(tm) >= n })
			time.Sleep(3 * identitySlowLoadWait)
			if got := loadsCounted(tm); got != n {
				t.Fatalf("%d loads for %d", got, n)
			}
			loadProgram(t, proc, 600)
		}
		// Then looks meet other loads, with no event and none seen running.
		eventually(t, "it is killed", func() bool {
			loadProgram(t, proc, 600)
			return strings.Contains(outcome(tm, 600), tried)
		})
	})
}

// A policy or chain that is gone when the program is loaded kills no more.
func TestWaitingKillIsLeftOutOnceWithdrawn(t *testing.T) {
	chain := killChain("c", "openat", "connect")
	policy := func(edit func(p *EnforcementPolicy)) func(tm *TraceManager) {
		return func(tm *TraceManager) {
			p := killPolicy()
			edit(&p)
			if err := tm.ReplacePolicies([]EnforcementPolicy{p}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name     string
		chain    bool
		withdraw func(tm *TraceManager)
		want     string
	}{
		{"policy kept", false, func(*TraceManager) {}, tried},
		{"policy replaced by an equal one", false, policy(func(p *EnforcementPolicy) { p.ID, p.Name = 7, "again" }), tried},
		{"policy edited under its ID", false, policy(func(p *EnforcementPolicy) { p.MatchFilename = "/srv/e/" }), tried},
		{"policy replaced by another", false, policy(func(p *EnforcementPolicy) { p.ID, p.MatchFilename = 7, "/srv/e/" }), "policy was disabled, deleted"},
		{"policy deleted", false, func(tm *TraceManager) { _ = tm.ReplacePolicies(nil) }, "policy was disabled, deleted"},
		{"policy disabled", false, policy(func(p *EnforcementPolicy) { p.Enabled = false }), "policy was disabled, deleted"},
		{"policy alerts now", false, policy(func(p *EnforcementPolicy) { p.Action = "alert" }), "policy was disabled, deleted"},
		{"chain kept", true, func(tm *TraceManager) {
			tm.SetCorrelationRules([]*tracefilter.CorrelationRule{killChain("other", "bind", "listen"), chain})
		}, tried},
		{"chain removed", true, func(tm *TraceManager) { tm.SetCorrelationRules(nil) }, "kill chain was changed, disabled or deleted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tm, proc := loadTest(t, 700)
			loaded := stillLoading(t, proc, 700, preload)
			if c.chain {
				tm.SetCorrelationRules([]*tracefilter.CorrelationRule{chain})
				evt := TraceEvent{PID: 700, TimestampNs: 1}
				tm.killForChain(&evt, chain, false)
			} else {
				kill(tm, 700)
			}
			c.withdraw(tm)
			loaded()
			eventually(t, "an outcome", func() bool { return outcome(tm, 700) != "" })
			if got := outcome(tm, 700); !strings.Contains(got, c.want) {
				t.Errorf("%q, want %q", got, c.want)
			}
		})
	}
}

// killTried waits until the log has a kill that the checks let through.
func killTried(t *testing.T, tm *TraceManager, what string) {
	t.Helper()
	eventually(t, what, func() bool {
		return slices.ContainsFunc(tm.policyEngine.GetEnforcementLog(0), func(e EnforcementLogEntry) bool {
			return strings.Contains(e.FailureReason, tried)
		})
	})
}

// Each policy that wants a process killed waits for itself: the second kills
// when the first is gone by the end of the load.
func TestSecondWaitingPolicyStillKills(t *testing.T) {
	tm, proc := loadTest(t, 700)
	first, second := killPolicy(), killPolicy()
	second.ID, second.MatchFilename = 2, "/srv/d/f"
	if err := tm.ReplacePolicies([]EnforcementPolicy{first, second}); err != nil {
		t.Fatal(err)
	}
	loaded := stillLoading(t, proc, 700, preload)
	kill(tm, 700)
	evt := TraceEvent{PID: 700, TimestampNs: 1}
	tm.userspaceKill(&evt, 2)
	if err := tm.ReplacePolicies([]EnforcementPolicy{second}); err != nil {
		t.Fatal(err)
	}
	loaded()
	killTried(t, tm, "the second policy kills")
}

// A chain that changes while its kill waits kills again when the process
// completes the new form: that kill is not taken for the waiting one.
func TestEditedChainKillsWhileItsOlderKillWaits(t *testing.T) {
	tm, proc := loadTest(t, 700)
	before, after := killChain("c", "openat", "connect"), killChain("c", "openat", "bind")
	tm.SetCorrelationRules([]*tracefilter.CorrelationRule{before})
	loaded := stillLoading(t, proc, 700, preload)
	tm.killForChain(&TraceEvent{PID: 700, TimestampNs: 1}, before, false)
	tm.SetCorrelationRules([]*tracefilter.CorrelationRule{after})
	tm.killForChain(&TraceEvent{PID: 700, TimestampNs: 2}, after, false)
	loaded()
	killTried(t, tm, "the chain in force kills")
}

// A chain deleted and made again with the same definition is one chain for a
// kill that waits: the process gets one kill.
func TestChainMadeAgainWhileItsKillWaitsKillsOnce(t *testing.T) {
	tm, proc := loadTest(t, 700)
	before, again := killChain("c", "openat", "connect"), killChain("d", "openat", "connect")
	tm.SetCorrelationRules([]*tracefilter.CorrelationRule{before})
	loaded := stillLoading(t, proc, 700, preload)
	tm.killForChain(&TraceEvent{PID: 700, TimestampNs: 1}, before, false)
	tm.SetCorrelationRules([]*tracefilter.CorrelationRule{again})
	tm.killForChain(&TraceEvent{PID: 700, TimestampNs: 2}, again, false)
	loaded()
	killTried(t, tm, "the chain in force kills")
	eventually(t, "every check ends", func() bool { return running(&tm.checks) == 0 && waits(tm) == 0 })
	kills := 0
	for _, e := range tm.policyEngine.GetEnforcementLog(0) {
		if strings.Contains(e.FailureReason, tried) {
			kills++
		}
	}
	if kills != 1 {
		t.Errorf("%d kills of one process for one chain", kills)
	}
}

// A load that ends while every place for a check is taken is judged once one is
// free.
func TestWaitingKillIsCheckedAgainWhenTheChecksAreFull(t *testing.T) {
	tm, proc := loadTest(t, 700)
	loaded := stillLoading(t, proc, 700, preload)
	kill(tm, 700)
	eventually(t, "no check runs", func() bool { return running(&tm.checks) == 0 })
	release := make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free)
	for key := range uint32(maxChecks) {
		tm.checks.run(100000+key, func() { <-release })
	}
	loaded()
	time.Sleep(3 * identitySlowLoadWait)
	if got := outcome(tm, 700); got != "" {
		t.Fatalf("%q with no free place", got)
	}
	free()
	eventually(t, "an outcome", func() bool { return strings.Contains(outcome(tm, 700), tried) })
}

// Stop ends the waits for programs that never finish loading.
func TestStopEndsTheWaitsForALoad(t *testing.T) {
	tm, proc := loadTest(t, 700, 701)
	stop := make(chan struct{})
	tm.stopped = stop
	for _, pid := range []uint32{700, 701} {
		stillLoading(t, proc, pid, preload)
		kill(tm, pid)
	}
	if n := waits(tm); n != 2 {
		t.Fatalf("%d processes waited for, want 2", n)
	}
	close(stop)
	eventually(t, "no wait is left", func() bool { return waits(tm) == 0 })
}

// A daemon that is being loaded is never killed, fast or slow, and the same
// program with a loader variable is once it is loaded.
func TestKillWaitsForAProgramStillBeingLoaded(t *testing.T) {
	for _, tc := range []struct {
		name  string
		loads time.Duration
		env   string
		want  string
	}{
		{"fast", 0, "A=1\x00", "protected system process"},
		{"fast, with a loader variable", 0, preload, tried},
		{"slow", identityLoadWait + 100*time.Millisecond, "A=1\x00", "protected system process"},
		{"slow, with a loader variable", identityLoadWait + 100*time.Millisecond, preload, tried},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tm, proc := loadTest(t, 300)
			loaded := stillLoading(t, proc, 300, tc.env)
			kill(tm, 300)
			time.Sleep(tc.loads)
			if got := outcome(tm, 300); got != "" || tm.unprotected(&TraceEvent{PID: 300}) {
				t.Fatalf("%q while it is loaded, or counted as unprotected", got)
			}
			loaded()
			eventually(t, "an outcome", func() bool { return outcome(tm, 300) != "" })
			if got := outcome(tm, 300); !strings.Contains(got, tc.want) {
				t.Errorf("%q, want %q", got, tc.want)
			}
		})
	}
}

// A refresh waits once for all programs that are being loaded, not once for
// each, and Stop ends the wait.
func TestRefreshWaitsOnceForProgramsBeingLoaded(t *testing.T) {
	const programs = 60
	entries := map[uint32]fakeProcEntry{}
	for pid := range uint32(programs) {
		entries[1000+pid] = hostDaemon("/usr/sbin/sshd", "sshd", 500)
	}
	proc := fakeProc(t, entries)
	for pid := range entries {
		stillLoading(t, proc, pid, "")
	}
	s := NewProtectedProcessSet(nil, nil)
	scan := func() time.Duration {
		start := time.Now()
		_, notes, err := s.scanProtectedTGIDs(proc, 1)
		if err != nil || len(notes.unsettled) != programs {
			t.Fatalf("%d unsettled (%v), want %d", len(notes.unsettled), err, programs)
		}
		return time.Since(start)
	}
	if took := scan(); took < identityLoadWait || took > 4*identityLoadWait {
		t.Errorf("a refresh waited %s for %d programs, want %s", took, programs, identityLoadWait)
	}
	stop := make(chan struct{})
	close(stop)
	s.stop = stop
	if took := scan(); took > identityLoadWait/2 {
		t.Errorf("a stopped refresh still waited %s", took)
	}
}
