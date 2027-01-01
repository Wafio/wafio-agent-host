//go:build linux

package ebpf

import (
	"slices"

	"github.com/cilium/ebpf"
)

// Result of a file open: optional maps of wafio_trace.o.
const (
	traceMapOpenCtl   = "trace_open_ctl"
	traceMapOpenStats = "trace_open_stats"
)

// TRACE_OPEN_* indexes of trace_open_stats (wafio_trace.h). Only the first
// is an open exported with its result; the others waited for one and were
// exported without it.
const (
	traceOpenResult    uint32 = 0
	traceOpenNoFull    uint32 = 1
	traceOpenNoNext    uint32 = 2
	traceOpenNoExit    uint32 = 3
	traceOpenNoRestart uint32 = 4
)

// traceOpenCtl mirrors struct trace_open_ctl (wafio_trace.h).
type traceOpenCtl struct {
	Defer uint32 // with traceOpenFile, trace_opened_file adds the file
	Late  uint32
}

const traceOpenFile uint32 = 2 // TRACE_OPEN_FILE

// openResultSyscalls are the open syscalls whose entry probe records the open
// and whose exit probe adds the result.
var openResultSyscalls = []string{"openat", "openat2", "open", "creat"}

// lateSyscalls are the other calls whose event waits for their exit when the
// path was unreadable at entry (trace_late_pending). execve also needs the probe
// that finishes a successful exec.
var lateSyscalls = []string{"execve", "execveat", "unlinkat", "unlink", "renameat2", "renameat", "rename",
	"fchmodat", "fchmodat2", "chmod", "fchownat", "chown", "lchown"}

// openResultReady reports whether the kernel may hold opens back for their
// result: every open entry probe that is attached has its exit probe attached
// too, and at least one is. An open whose exit probe is missing would wait
// until the thread's next open or exit, so one missing probe turns the whole
// feature off and every open leaves at entry, as an attempt.
func openResultReady(attached []string) bool {
	return exitProbesReady(attached, openResultSyscalls)
}

// latePathReady is openResultReady for the events of trace_late_pending.
func latePathReady(attached []string) bool {
	return exitProbesReady(attached, lateSyscalls) && slices.Contains(attached, "sched_process_exec_late")
}

func exitProbesReady(attached, syscalls []string) bool {
	entered := false
	for _, syscall := range syscalls {
		if !slices.Contains(attached, "sys_enter_"+syscall) {
			continue
		}
		if !slices.Contains(attached, "sys_exit_"+syscall) {
			return false
		}
		entered = true
	}
	return entered
}

// holdOpens has the kernel hold opens for their result from here on, when the exit
// probes of the open calls, the first of traceProbes, are all attached: an open during
// the rest of the start is stored with its result too. armOpenResult has the last word.
func (tm *TraceManager) holdOpens(coll *ebpf.Collection) {
	if m := coll.Maps[traceMapOpenCtl]; m != nil && len(tm.probeFailures) == 0 {
		_ = m.Put(uint32(0), traceOpenCtl{Defer: 1}) // armOpenResult reports a failing map
	}
}

// armOpenResult tells the kernel to hold opens for their result once every
// probe is attached, and not to where one is missing, whatever holdOpens set.
// Called from Start with tm.mu held, after the probes attach.
func (tm *TraceManager) armOpenResult() {
	tm.openResultArmed = false
	if tm.openCtlMap == nil {
		tm.log.Printf("open results unavailable: trace object predates them; open events carry no result")
		return
	}
	var ctl traceOpenCtl
	if openResultReady(tm.linkNames) {
		ctl.Defer = 1
	} else {
		tm.log.Printf("open results off: an open exit probe is not attached; open events carry no result")
	}
	if latePathReady(tm.linkNames) {
		ctl.Late = 1
	} else {
		tm.log.Printf("late paths off: an exit probe is not attached; an exec, unlink, rename, chmod or chown whose path is unreadable at entry is recorded without it")
	}
	if err := tm.openCtlMap.Put(uint32(0), ctl); err != nil {
		tm.log.Printf("open results off: arming the kernel failed: %v", err)
		return
	}
	tm.openResultArmed = ctl.Defer == 1
}

// readOpenResultCounters sums trace_open_stats: open events exported with
// their result, and those that waited for one and were exported without it.
func readOpenResultCounters(m *ebpf.Map) (known, unknown uint64) {
	known = sumPerCPU(m, traceOpenResult)
	unknown = sumPerCPU(m, traceOpenNoFull) + sumPerCPU(m, traceOpenNoNext) +
		sumPerCPU(m, traceOpenNoExit) + sumPerCPU(m, traceOpenNoRestart)
	return known, unknown
}
