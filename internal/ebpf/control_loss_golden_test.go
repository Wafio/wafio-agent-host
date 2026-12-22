//go:build linux

package ebpf

import (
	"testing"
	"time"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

var lossGoldenTime = time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)

// lossAlert is the trace event an input raises, nil when none.
func lossAlert(e TraceEvent, ok bool) *TraceEvent {
	if !ok {
		return nil
	}
	return &e
}

func TestGoldenAgentLossAlerts(t *testing.T) {
	type input struct {
		Kernel uint64 `json:"kernel"`
		// Queue and Delivery count noise, watched and significant events.
		Queue    traceClassCounts `json:"queue"`
		Delivery traceClassCounts `json:"delivery"`
	}
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   input
	}{
		{"nothing lost", input{}},
		{"kernel loss alone is not the agent's", input{Kernel: 5}},
		{"noise is low", input{Queue: traceClassCounts{7, 0, 0}}},
		{"watched events are medium", input{Delivery: traceClassCounts{1, 2, 0}}},
		{"significant events are high", input{Queue: traceClassCounts{1, 2, 3}, Delivery: traceClassCounts{0, 0, 4}}},
	} {
		d := traceLossTotals{Kernel: c.in.Kernel, Queue: c.in.Queue, Delivery: c.in.Delivery}
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: lossAlert(traceAgentLossAlert(d, lossGoldenTime))})
	}
	golden.Check(t, "control", "loss_alerts_agent", cases)
}

func TestGoldenKernelLossAlerts(t *testing.T) {
	type counters struct {
		BulkLost     uint64 `json:"bulk_lost"`
		PriorityFull uint64 `json:"priority_full"`
		PriorityLost uint64 `json:"priority_lost"`
	}
	type input struct {
		Previous counters `json:"previous"`
		Current  counters `json:"current"`
	}
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   input
	}{
		{"no new loss", input{counters{3, 2, 1}, counters{3, 2, 1}}},
		{"priority ring overflow alone is low", input{Current: counters{PriorityFull: 4}}},
		{"shared ring loss is medium", input{counters{BulkLost: 10}, counters{BulkLost: 15}}},
		{"a lost kill candidate is high", input{Current: counters{BulkLost: 1, PriorityFull: 2, PriorityLost: 3}}},
		{"a counter that restarted counts in full", input{counters{BulkLost: 100}, counters{BulkLost: 7}}},
	} {
		counted := func(v counters) traceLossCounters {
			return traceLossCounters{BulkLost: v.BulkLost, PriorityFull: v.PriorityFull, PriorityLost: v.PriorityLost}
		}
		alert := lossAlert(traceLossAlert(counted(c.in.Previous), counted(c.in.Current), lossGoldenTime))
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: alert})
	}
	golden.Check(t, "control", "loss_alerts_kernel", cases)
}

func TestGoldenShedAlerts(t *testing.T) {
	type input struct {
		// Previous and Current are events shed per event type.
		Previous map[uint32]uint64 `json:"previous"`
		Current  map[uint32]uint64 `json:"current"`
		Streak   int               `json:"streak"`
	}
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   input
	}{
		{"nothing shed", input{Previous: map[uint32]uint64{TraceOpen: 4}, Current: map[uint32]uint64{TraceOpen: 4}, Streak: 1}},
		{"first check is medium, types in order", input{Current: map[uint32]uint64{TraceConnect: 2, TraceOpen: 9}, Streak: 1}},
		{"a short streak is named", input{Current: map[uint32]uint64{TraceOpen: 1}, Streak: 2}},
		{"a long streak is high", input{Current: map[uint32]uint64{TraceOpen: 1}, Streak: traceShedHighStreak}},
		{"a large count is high at once", input{Current: map[uint32]uint64{TraceOpen: traceShedHighCount}, Streak: 1}},
		{"a restarted counter counts in full", input{Previous: map[uint32]uint64{TraceOpen: 50}, Current: map[uint32]uint64{TraceOpen: 3}, Streak: 1}},
	} {
		alert := lossAlert(traceShedAlert(c.in.Previous, c.in.Current, c.in.Streak, lossGoldenTime))
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: alert})
	}
	golden.Check(t, "control", "loss_alerts_shed", cases)
}
