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
func TestKillChainNeedsAChainThenAndNow(t *testing.T) {
	chain := func(id string, first ...string) *tracefilter.CorrelationRule {
		stages := []tracefilter.CorrelationStage{}
		for _, name := range first {
			stages = append(stages, tracefilter.CorrelationStage{Within: time.Minute,
				Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: name}}})
		}
		return &tracefilter.CorrelationRule{ID: id, Name: id, Action: tracefilter.CorrelationActionKill,
			Entity: tracefilter.CorrelateByProcess, MaxSpan: time.Minute, Stages: stages}
	}
	seen := chain("seen", "openat", "connect")
	other := chain("other", "bind", "listen")
	narrowed := chain("seen", "openat", "connect")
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

	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	old := kernelNow(t)
	for i := range chainSetsKept + 3 {
		tm.SetCorrelationRules([]*tracefilter.CorrelationRule{chain(fmt.Sprint(i), "openat", "connect")})
		tm.SetCorrelationRules([]*tracefilter.CorrelationRule{chain(fmt.Sprint(i), "openat", "connect")})
	}
	if n := len(*tm.correlation.Load()); n != chainSetsKept {
		t.Errorf("%d chain sets kept, want %d", n, chainSetsKept)
	}
	for i, name := range []string{"openat", "connect"} { // before the first set
		tm.correlate(&TraceEvent{EventName: name, PID: 4194303, MonotonicNs: old, TimestampNs: int64(i + 1)}, old)
	}
	if n := tm.correlationKilled.Load(); n != 0 {
		t.Errorf("%d kills for events older than the chains kept", n)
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
