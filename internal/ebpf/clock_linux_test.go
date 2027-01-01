//go:build linux

package ebpf

import (
	"io"
	"log"
	"reflect"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// The conversions read the kernel's clock and the wall clock when they are
// called: nothing is kept from the start of the agent.
func TestKernelTimeFollowsTheWallClockNow(t *testing.T) {
	m := NewManager(ManagerConfig{}, nil)
	mono := func() uint64 {
		t.Helper()
		now, err := monotonicNow()
		if err != nil {
			t.Fatal(err)
		}
		return now
	}
	before := mono()
	if now := m.ktimeNow(); now < before || now > mono() {
		t.Errorf("ktimeNow %d is not CLOCK_MONOTONIC (%d)", now, before)
	}
	in := func(d time.Duration) uint64 { return m.wallToKtime(time.Now().Add(d).UnixNano()) }
	if left := time.Duration(i64FromU64(in(time.Minute) - mono())); left < 59*time.Second || left > 61*time.Second {
		t.Errorf("a deadline in a minute is %v from now in kernel time", left)
	}
	if got := m.wallToKtime(0); got != 0 {
		t.Errorf("a deadline before the boot: %d, want 0", got)
	}
	at := mono()
	first := m.bpfTimeToWall(at)
	for range 1000 {
		if again := m.bpfTimeToWall(at); !again.Equal(first) {
			t.Fatalf("one kernel time is shown as %v and then as %v", first, again)
		}
	}
	if off := time.Since(m.bpfTimeToWall(mono())); off < -time.Second || off > time.Second {
		t.Errorf("kernel time now is shown %v from the wall clock", off)
	}
}

// A pause in one reading of the two clocks does not move the times shown, a step
// of the wall clock does.
func TestNextOffset(t *testing.T) {
	const last, pause, step = int64(5 * time.Hour), int64(time.Second), int64(time.Hour)
	for _, c := range []struct {
		name  string
		reads []int64
		want  int64
	}{
		{"unchanged", []int64{last + int64(time.Millisecond)}, last},
		{"a pause", []int64{last + pause, last + 1}, last},
		{"set forward", []int64{last + step, last + step + 1, last + step + 2}, last + step},
		{"set back, with a pause", []int64{last - step + pause, last - step, last - step + 1}, last - step},
	} {
		reads := c.reads
		got := nextOffset(last, func() int64 {
			off := reads[0]
			reads = reads[1:]
			return off
		})
		if got != c.want || len(reads) != 0 {
			t.Errorf("%s: %v with %d readings left, want %v", c.name, time.Duration(got), len(reads), time.Duration(c.want))
		}
	}
}

// The wall clock can be far from where it was when the agent started by the time
// the chains come. Their old progress still goes: not every process that took one
// step is kept.
func TestKillChainsDropOldProgress(t *testing.T) {
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	at, err := monotonicNow()
	if err != nil {
		t.Fatal(err)
	}
	tm.policyEngine.clock = func() uint64 { return at }
	tm.SetCorrelationRules([]*tracefilter.CorrelationRule{{
		ID: "c", Name: "c", Entity: tracefilter.CorrelateByProcess, MaxSpan: time.Minute, Action: tracefilter.CorrelationActionKill,
		Stages: []tracefilter.CorrelationStage{
			{Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "openat"}}},
			{Within: time.Second, Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "execve"}}},
		},
	}})
	for i := range uint32(100) {
		mono := at + uint64(i)*uint64(5*time.Minute)
		tm.correlate(&TraceEvent{EventName: "openat", PID: 4194303 + i, ProcessStartNs: 1, MonotonicNs: mono}, mono)
	}
	engine := reflect.ValueOf((*tm.correlation.Load())[0].chains[0].engine).Elem()
	if held := engine.FieldByName("chain").MapIndex(reflect.ValueOf("c")).Len(); held == 0 || held > 10 {
		t.Errorf("%d of 100 processes held, five minutes apart", held)
	}
}

// The wall clock is set back an hour between two steps: the chain measures the
// time between them on the kernel's clock and completes.
func TestKillChainsMeasureKernelTime(t *testing.T) {
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	tm.SetCorrelationRules([]*tracefilter.CorrelationRule{{
		ID: "c", Name: "c", Entity: tracefilter.CorrelateByCgroup, MaxSpan: time.Minute, Action: tracefilter.CorrelationActionKill,
		Stages: []tracefilter.CorrelationStage{
			{Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "openat"}}},
			{Within: time.Second, Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "execve"}}},
		},
	}})
	at, err := monotonicNow()
	if err != nil {
		t.Fatal(err)
	}
	step := func(name string, mono uint64, wall time.Time) {
		tm.correlate(&TraceEvent{EventName: name, PID: 4194303, CgroupID: 42, MonotonicNs: mono, TimestampNs: wall.UnixNano()}, mono)
	}
	step("openat", at, time.Now())
	step("execve", at+uint64(time.Millisecond), time.Now().Add(-time.Hour))
	if log := tm.policyEngine.GetEnforcementLog(10); len(log) != 1 {
		t.Errorf("enforcement log has %d entries, want the completed chain: %+v", len(log), log)
	}
}
