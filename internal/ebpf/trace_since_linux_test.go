//go:build linux

package ebpf

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// The manager keeps the times of its policies on the clock the kernel stamps
// events with, and judges an open that waited by when it returned.
func TestTraceManagerJudgesByTheKernelClock(t *testing.T) {
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	before := kernelNow(t)
	if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 1, Name: "files", Enabled: true,
		MatchFilename: "/srv/d/", Action: "kill"}}); err != nil {
		t.Fatal(err)
	}
	after := kernelNow(t)
	for at, want := range map[uint64]uint32{before - 1: ActionAlert, after: ActionKill} {
		if got, _ := tm.policyEngine.Evaluate(TraceEvent{EventName: "openat", Filename: "/srv/d/f", MonotonicNs: at}); got != want {
			t.Errorf("event at %d: %s, want %s", at, actionName(got), actionName(want))
		}
	}

	record := make([]byte, TraceEventSizeWithIdentity)
	binary.LittleEndian.PutUint64(record[traceAddrOff:], 700)
	if at := eventMarks(record).at(&TraceEvent{MonotonicNs: 500}); at != 500 {
		t.Errorf("an event without a result is judged at %d", at)
	}
	binary.LittleEndian.PutUint32(record[TraceEventSize:], traceEvtOpenResult)
	if at := eventMarks(record).at(&TraceEvent{MonotonicNs: 500}); at != 700 {
		t.Errorf("an open that returned at 700 is judged at %d", at)
	}
}

func kernelNow(t *testing.T) uint64 {
	t.Helper()
	now, err := monotonicNow()
	if err != nil {
		t.Fatal(err)
	}
	return now
}

// A kill chain takes an event from before the chains in force as a step only
// when the chains of its time did, and kills only when they killed for it too.
// killChain is a kill chain of one process: an event of each name in turn.
func killChain(id string, names ...string) *tracefilter.CorrelationRule {
	stages := []tracefilter.CorrelationStage{}
	for _, name := range names {
		stages = append(stages, tracefilter.CorrelationStage{Within: time.Minute,
			Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: name}}})
	}
	return &tracefilter.CorrelationRule{ID: id, Name: id, Action: tracefilter.CorrelationActionKill,
		Entity: tracefilter.CorrelateByProcess, MaxSpan: time.Minute, Stages: stages}
}

// Steps of before a change, read after it: the chain they completed then kills
// when it is in force unchanged, and is logged when it has changed.
func TestKillChainNeedsAChainThenAndNow(t *testing.T) {
	seen := killChain("seen", "openat", "connect")
	other := killChain("other", "bind", "listen")
	narrowed := killChain("seen", "openat", "connect")
	narrowed.Stages[1].Conditions = append(narrowed.Stages[1].Conditions,
		tracefilter.CorrelationCondition{Field: "event_name", Op: "neq", Value: "bind"})
	recreated := killChain("seen", "openat", "connect")
	recreated.ID, recreated.Name = "new-id", "renamed"
	for _, c := range []struct {
		name          string
		before, after []*tracefilter.CorrelationRule
		log           string // action and name of the one log entry, "" none
	}{
		{"another chain added", []*tracefilter.CorrelationRule{seen}, []*tracefilter.CorrelationRule{seen, other}, "kill Correlation: seen"},
		{"same chain, new ID and name", []*tracefilter.CorrelationRule{seen}, []*tracefilter.CorrelationRule{recreated}, "kill Correlation: renamed"},
		{"changed", []*tracefilter.CorrelationRule{seen}, []*tracefilter.CorrelationRule{narrowed}, "alert Correlation: seen"},
		{"disabled or deleted", []*tracefilter.CorrelationRule{seen}, []*tracefilter.CorrelationRule{other}, ""},
		{"all removed", []*tracefilter.CorrelationRule{seen}, nil, ""},
		{"new chain", []*tracefilter.CorrelationRule{other}, []*tracefilter.CorrelationRule{other, seen}, ""},
		{"no chains before", nil, []*tracefilter.CorrelationRule{seen}, ""},
	} {
		tm, load, read := chainManager()
		load(100, c.before...)
		load(200, c.after...)
		read(4194303, 150, "openat") // no process has this PID
		read(4194303, 160, "connect")
		entries, got := tm.policyEngine.GetEnforcementLog(10), ""
		for _, e := range entries {
			got += e.Action + " " + e.PolicyName
			if e.Action == "alert" && (e.Event.ActionName != "alert" || !strings.HasPrefix(e.FailureReason, "alert only, no kill: ")) {
				t.Errorf("%s: %+v", c.name, e)
			}
		}
		if got != c.log || tm.correlationKilled.Load() != uint64(strings.Count(c.log, "kill")) {
			t.Errorf("%s: %d kills, log %q, want %q", c.name, tm.correlationKilled.Load(), got, c.log)
		}
	}
}

// A change starts all chains over: what happened before it is no step of the
// chains in force, whether they are new or not.
func TestEventFromBeforeAChangeStepsNoChainInForce(t *testing.T) {
	x, y := killChain("x", "openat", "listen"), killChain("y", "openat", "connect")
	tm, load, read := chainManager()
	load(100, x)
	load(200, x, y)
	read(4194303, 150, "openat") // only x was in force
	read(4194303, 250, "connect")
	read(4194302, 150, "openat")
	read(4194302, 250, "listen")
	if n := tm.correlationKilled.Load(); n != 0 {
		t.Errorf("%d kills", n)
	}
}

// chainManager is a manager with a clock the test sets. load applies chains at
// a time; read correlates an event of a process that happened at a time.
func chainManager() (tm *TraceManager, load func(uint64, ...*tracefilter.CorrelationRule), read func(uint32, uint64, string)) {
	tm = NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	now := uint64(0)
	tm.policyEngine.clock = func() uint64 { return now }
	load = func(at uint64, rules ...*tracefilter.CorrelationRule) {
		now = at
		tm.SetCorrelationRules(rules)
	}
	read = func(pid uint32, at uint64, name string) {
		tm.correlate(&TraceEvent{EventName: name, PID: pid, MonotonicNs: at, TimestampNs: int64(at)}, at)
	}
	return tm, load, read
}

// Edits of other chains spare no chain whose steps all happened before them.
func TestKillChainStaysAcrossEditsOfOthers(t *testing.T) {
	seen := killChain("seen", "openat", "connect")
	tm, load, read := chainManager()
	load(100, seen)
	for i := range uint64(40) {
		load(200+i, seen, killChain(fmt.Sprint(i), "bind", "listen"))
	}
	read(4194303, 150, "openat")
	read(4194303, 160, "connect")
	if n := tm.correlationKilled.Load(); n != 1 {
		t.Errorf("%d kills, want 1", n)
	}
}

// A burst of late events costs the same with all sets kept as with one: each
// goes to the chains of its time only.
func TestLateEventsStepOneChainSet(t *testing.T) {
	seen := killChain("seen", "openat", "connect")
	tm, load, read := chainManager()
	load(100, seen)
	for i := range uint64(chainSetsKept - 1) {
		load(200+i, seen, killChain(fmt.Sprint(i), "openat", "listen"))
	}
	const processes = 10_000
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	for pid := range uint32(processes) {
		read(pid+1, 150, "openat")
	}
	elapsed := time.Since(start)
	runtime.GC()
	runtime.ReadMemStats(&after)
	held := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	allocs := testing.AllocsPerRun(100, func() { read(1, 150, "openat") })
	t.Logf("%d sets, %d late events: %v, %d KiB held, %.0f allocations each", len(*tm.correlation.Load()), processes, elapsed, held/1024, allocs)
	if held > 10<<20 || allocs > 30 {
		t.Errorf("%d KiB held, %.0f allocations an event", held/1024, allocs)
	}
}

func TestReplacedKillChainsKeepNoProcessState(t *testing.T) {
	seen := killChain("seen", "openat", "connect")
	tm, load, read := chainManager()
	load(100, seen)
	read(4194303, 150, "openat")
	load(200, seen, killChain("other", "bind", "listen"))
	if live := (*tm.correlation.Load())[0].engine.LiveChains(time.Unix(0, 200)); len(live) != 0 {
		t.Errorf("the replaced chains hold %v", live)
	}
}

func TestKillChainsKeptAreBounded(t *testing.T) {
	seen, other := killChain("seen", "openat", "connect"), killChain("other", "bind", "listen")
	minute := uint64(time.Minute)
	tm, load, read := chainManager()
	load(1, seen)
	load(2*minute, seen, other)
	load(13*minute, seen) // the first chains ended over 10 minutes ago
	read(4194303, 100, "openat")
	read(4194303, 101, "connect")
	if n := len(*tm.correlation.Load()); n != 2 || tm.correlationKilled.Load() != 0 {
		t.Errorf("by age: %d sets kept, %d kills for events older than them", n, tm.correlationKilled.Load())
	}
	for i := range chainSetsKept + 3 {
		load(14*minute, [][]*tracefilter.CorrelationRule{{seen, other}, {seen}}[i%2]...)
	}
	if n := len(*tm.correlation.Load()); n != chainSetsKept {
		t.Errorf("by number: %d sets kept, want %d", n, chainSetsKept)
	}
}

// A policy edited right after a process broke it, in a way that keeps the act
// forbidden, still kills the process, with Kill blocking on and off.
func TestKernelKillBlockingAcrossAnEdit(t *testing.T) {
	dir := killBlockingLab(t)
	for _, blocking := range []bool{false, true} {
		t.Run(fmt.Sprint("blocking ", blocking), func(t *testing.T) {
			tm := startKillBlocking(t, dir, TraceManagerConfig{})
			tm.SetKillBlocking(&blocking)
			bin, tmp := switchProgram(t), t.TempDir()
			policy := func(round int) []EnforcementPolicy {
				p := switchPolicy(1, filepath.Join(tmp, "v"))
				if round%2 == 1 {
					p.MatchFilename += "," + filepath.Join(tmp, "other")
				}
				return []EnforcementPolicy{p}
			}
			if err := tm.ReplacePolicies(policy(0)); err != nil {
				t.Fatal(err)
			}
			const rounds = 60
			lived, refused := 0, 0
			for round := 1; round <= rounds; round++ {
				victim := filepath.Join(tmp, fmt.Sprint("v", round))
				if err := os.WriteFile(victim, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				cmd := switchCommand(bin, "sleep 50ms\nunlink "+victim+"\nsleep 1500ms")
				out, err := cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				lines := bufio.NewReader(out)
				if blocking {
					// The unlink follows this line.
					_, _ = lines.ReadString('\n')
					time.Sleep(time.Duration(round%20) * 100 * time.Microsecond)
				} else {
					for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
						if _, err := os.Lstat(victim); err != nil {
							break
						}
					}
				}
				if err := tm.ReplacePolicies(policy(round)); err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, lines)
				if err := cmd.Wait(); !killedBySIGKILL(err) {
					lived++
				}
				if _, err := os.Lstat(victim); err == nil {
					refused++
				}
			}
			t.Logf("%d of %d lived, %d unlinks refused", lived, rounds, refused)
			if lived != 0 {
				t.Errorf("%d of %d processes lived through an edit that kept the act forbidden", lived, rounds)
			}
			// A change of the tables refuses nothing for lsmQuiesce, so the edit
			// that comes with no delay (3 rounds) can let its unlink through.
			if blocking && refused < rounds-3 || !blocking && refused != 0 {
				t.Errorf("%d unlinks refused", refused)
			}
		})
	}
}

// An open that waited from before the policy came until after it succeeded under
// the policy.
func TestKernelKillBlockingOpenThatReturnsLater(t *testing.T) {
	tm := startKillBlocking(t, killBlockingLab(t), TraceManagerConfig{})
	const rounds = 10
	lived := 0
	for i := range rounds {
		if err := tm.ReplacePolicies(nil); err != nil {
			t.Fatal(err)
		}
		fifo := filepath.Join(t.TempDir(), "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "exec 3<"+fifo+"; sleep 1; exit 0")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond) // it waits in the open
		if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: u32FromInt(i + 1), Name: "fifo", Enabled: true,
			Action: "kill", EventTypes: []string{"openat"}, MatchFilename: fifo}}); err != nil {
			t.Fatal(err)
		}
		writer, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); !killedBySIGKILL(err) {
			lived++
		}
		_ = writer.Close()
	}
	if lived != 0 {
		t.Errorf("%d of %d processes lived after an open that returned under the policy", lived, rounds)
	}
}
