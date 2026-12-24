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

func TestKillChainNeedsAChainThenAndNow(t *testing.T) {
	seen := killChain("seen", "openat", "connect")
	other := killChain("other", "bind", "listen")
	narrowed := killChain("seen", "openat", "connect")
	narrowed.Stages[1].Conditions = append(narrowed.Stages[1].Conditions,
		tracefilter.CorrelationCondition{Field: "event_name", Op: "neq", Value: "bind"})
	for _, c := range []struct {
		name          string
		before, after []*tracefilter.CorrelationRule
		killed        uint64
	}{
		{"another chain added", []*tracefilter.CorrelationRule{seen}, []*tracefilter.CorrelationRule{seen, other}, 1},
		{"narrowed", []*tracefilter.CorrelationRule{seen}, []*tracefilter.CorrelationRule{narrowed}, 1},
		{"new chain", []*tracefilter.CorrelationRule{other}, []*tracefilter.CorrelationRule{other, seen}, 0},
		{"no chains before", nil, []*tracefilter.CorrelationRule{seen}, 0},
		{"removed", []*tracefilter.CorrelationRule{seen}, []*tracefilter.CorrelationRule{other}, 0},
	} {
		tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
		tm.SetCorrelationRules(c.before)
		opened, connected := kernelNow(t), kernelNow(t)+1
		time.Sleep(time.Millisecond)
		tm.SetCorrelationRules(c.after)
		// Both read after the change. No process has this PID.
		for i, e := range []struct {
			name string
			at   uint64
		}{{"openat", opened}, {"connect", connected}} {
			tm.correlate(&TraceEvent{EventName: e.name, PID: 4194303, MonotonicNs: e.at, TimestampNs: int64(i + 1)}, e.at)
		}
		if got := tm.correlationKilled.Load(); got != c.killed {
			t.Errorf("%s: %d kills, want %d", c.name, got, c.killed)
		}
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

// Edits of other chains spare no chain that stayed the same, whenever its steps
// happened between them.
func TestKillChainStaysAcrossEditsOfOthers(t *testing.T) {
	seen := killChain("seen", "openat", "connect")
	tm, load, read := chainManager()
	load(100, seen)
	for i := range uint64(40) {
		load(200+i*10, seen, killChain(fmt.Sprint(i), "bind", "listen"))
	}
	// All read after the last edit: one process with both steps before the
	// first edit, one with edits in between.
	read(4194302, 150, "openat")
	read(4194302, 160, "connect")
	read(4194303, 205, "openat")
	read(4194303, 405, "connect")
	if n := tm.correlationKilled.Load(); n != 2 {
		t.Errorf("%d kills, want 2", n)
	}
}

func TestSparedKillChainIsLogged(t *testing.T) {
	escalate := killChain("seen", "openat", "connect")
	escalate.Action = tracefilter.CorrelationActionEscalate
	tm, load, read := chainManager()
	load(100, escalate)
	load(200, killChain("seen", "openat", "connect"))
	read(4194303, 150, "openat")
	read(4194303, 160, "connect")
	log := tm.policyEngine.DrainEnforcementLog(10)
	if tm.correlationKilled.Load() != 0 || len(log) != 1 || log[0].Action != "alert" || log[0].Event.ActionName != "alert" ||
		log[0].PolicyName != "Correlation: seen" || !strings.HasPrefix(log[0].FailureReason, "alert only, no kill: ") {
		t.Errorf("%d kills, log %+v", tm.correlationKilled.Load(), log)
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
	for i := range pastVersionsKept + 3 {
		load(14*minute, [][]*tracefilter.CorrelationRule{{seen, other}, {seen}}[i%2]...)
	}
	if n := len(*tm.correlation.Load()); n != pastVersionsKept+1 {
		t.Errorf("by number: %d sets kept, want %d", n, pastVersionsKept+1)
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
