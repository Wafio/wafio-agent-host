//go:build linux

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

var errDeferredExpired = errors.New("event expired before deferred request")

type deferredSignal struct {
	ProcessStartNs uint64
	ExpiresNs      uint64
	State          uint64
	Result         int32
	PolicyID       uint32
	Tgid           uint32 // the map key again: the kernel writes only its own request
	Pad            uint32
}

func deferredRequest(evt TraceEvent, now uint64) (deferredSignal, error) {
	if evt.PID <= 1 || evt.PID == agentPID() {
		return deferredSignal{}, fmt.Errorf("protected process")
	}
	if evt.ProcessStartNs == 0 {
		return deferredSignal{}, fmt.Errorf("stable process identity unavailable")
	}
	if evt.MonotonicNs == 0 || now < evt.MonotonicNs || now-evt.MonotonicNs >= uint64(time.Second) {
		return deferredSignal{}, errDeferredExpired
	}
	return deferredSignal{ProcessStartNs: evt.ProcessStartNs, ExpiresNs: evt.MonotonicNs + uint64(time.Second),
		Result: deferredResultPending, PolicyID: evt.PolicyID, Tgid: evt.PID}, nil
}

func monotonicNow() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return u64FromInt64(ts.Nano()), nil
}

// monotonicStart is the start of a process, which the kernel gives in CLOCK_BOOTTIME, in
// CLOCK_MONOTONIC as the time of an event.
func monotonicStart(start uint64) (uint64, bool) {
	now, err := monotonicNow()
	var boot unix.Timespec
	if err != nil || unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil {
		return 0, false
	}
	asleep := u64FromInt64(boot.Nano()) - now // the clocks differ by the time the host slept
	return start - asleep, start > asleep
}

// requestDeferredSignal asks the kernel to kill the process of evt at its next traced call within
// a second of evt or, while the agent waits to kill it too, until expireRequest.
func (tm *TraceManager) requestDeferredSignal(evt TraceEvent, waits bool) error {
	if tm.deferredMap == nil {
		return fmt.Errorf("deferred termination unsupported by loaded trace object")
	}
	now, err := monotonicNow()
	if err != nil {
		return err
	}
	stamped := evt
	if waits && evt.MonotonicNs != 0 && evt.MonotonicNs < now {
		stamped.MonotonicNs = now // checks may have taken longer than the second
	}
	request, err := deferredRequest(stamped, now)
	if err != nil {
		return err
	}
	if waits {
		request.ExpiresNs = math.MaxInt64
	}
	tm.deferredMu.Lock()
	defer tm.deferredMu.Unlock()
	if previous, ok := tm.deferredEvents[evt.PID]; ok && previous.ProcessStartNs == evt.ProcessStartNs {
		// The original matched request owns this process until its outcome.
		tm.policyEngine.RecordSignalCoalesced(evt.PolicyID, evt)
		return nil
	}
	if err := tm.deferredMap.Update(evt.PID, request, ebpf.UpdateNoExist); err != nil {
		return fmt.Errorf("queue deferred signal: %w", err)
	}
	evt.SignalOutcome = "requested"
	tm.deferredEvents[evt.PID] = evt
	tm.deferredPrograms[evt.PID] = tm.programs.last(evt.PID, evt.ProcessStartNs)
	tm.policyEngine.RecordSignalRequested(evt.PolicyID, evt)
	return nil
}

func (tm *TraceManager) deferredSignalLoop(ctx context.Context) {
	defer tm.wg.Done()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tm.collectDeferredSignals()
		}
	}
}

func (tm *TraceManager) collectDeferredSignals() {
	now, err := monotonicNow()
	if err != nil {
		return
	}
	tm.deferredMu.Lock()
	defer tm.deferredMu.Unlock()
	for pid, evt := range tm.deferredEvents {
		var request deferredSignal
		if err := tm.deferredMap.Lookup(pid, &request); err != nil {
			continue
		}
		if !deferredRequestDone(request.State, request.Result, request.ExpiresNs, now) {
			continue
		}
		evt.SignalOutcome = "accepted"
		var signalErr error
		if request.State != 2 || request.Result == -110 {
			evt.SignalOutcome = "expired"
			signalErr = fmt.Errorf("deferred termination expired before a covered hook")
		} else if request.Result != 0 {
			evt.SignalOutcome = "failed"
			evt.SignalError = request.Result
			signalErr = fmt.Errorf("deferred signal failed: %d", request.Result)
			if request.Result == -1 {
				// check_deferred_signal refuses trace_protected_tgids entries
				// with -1; the helper's own EPERM (exiting task) is -1 too.
				signalErr = fmt.Errorf("deferred signal refused (-1): protected process or not permitted")
			}
		}
		tm.finishDeferredLocked(evt, signalErr)
	}
}

// finishDeferredLocked records the outcome of the request for evt, which evt names, and ends it.
func (tm *TraceManager) finishDeferredLocked(evt TraceEvent, err error) {
	tm.policyEngine.RecordSignalOutcome(evt.PolicyID, evt, err)
	evt.OutcomeUpdate = true
	tm.events.push.pushEncoded(evt, tm.deferredPrograms[evt.PID], nil)
	if err == nil {
		tm.noteKilledLocked(evt.PID, evt.ProcessStartNs, evt.PolicyID)
	}
	_ = tm.deferredMap.Delete(evt.PID)
	delete(tm.deferredEvents, evt.PID)
	delete(tm.deferredPrograms, evt.PID)
}

// killedMeanwhile ends the request for the process of evt, which was killed without it: the
// kernel would find the process exiting and refuse. It reports whether this is the first kill of
// the process and no request has the outcome of it.
func (tm *TraceManager) killedMeanwhile(evt *TraceEvent, policyID uint32) (first bool) {
	tm.deferredMu.Lock()
	defer tm.deferredMu.Unlock()
	if asked, ok := tm.deferredEvents[evt.PID]; ok && asked.ProcessStartNs == evt.ProcessStartNs {
		asked.SignalOutcome = "accepted"
		tm.finishDeferredLocked(asked, nil)
		return false
	}
	return tm.noteKilledLocked(evt.PID, evt.ProcessStartNs, policyID)
}

// noteKilledLocked keeps that a process was killed, for which policy, and reports whether it is new.
func (tm *TraceManager) noteKilledLocked(pid uint32, start uint64, policyID uint32) bool {
	key := procKey{pid, start}
	if _, known := tm.killed[key]; known {
		return false
	}
	if tm.killed == nil {
		tm.killed = make(map[procKey]uint32)
	}
	trimTo(tm.killed, maxRepeatKeys)
	tm.killed[key] = policyID
	return true
}

// killedAlready is the outcome of an earlier kill of the process of o by the same policy, "" without
// one. An event from before that kill can be read after it, and is no other kill.
func (tm *TraceManager) killedAlready(o *killOrder) string {
	if o.chain != nil || o.asked {
		return ""
	}
	tm.deferredMu.Lock()
	defer tm.deferredMu.Unlock()
	if policy, killed := tm.killed[procKey{o.evt.PID, o.evt.ProcessStartNs}]; killed && policy == o.policyID {
		return "accepted"
	}
	if asked, open := tm.deferredEvents[o.evt.PID]; open && asked.ProcessStartNs == o.evt.ProcessStartNs && asked.PolicyID == o.policyID {
		return "requested"
	}
	return ""
}

// expireRequest ends the request for the process of key, unless the kernel has answered it.
func (tm *TraceManager) expireRequest(key procKey) {
	now, err := monotonicNow()
	tm.deferredMu.Lock()
	defer tm.deferredMu.Unlock()
	var request deferredSignal
	if asked, ok := tm.deferredEvents[key.pid]; !ok || asked.ProcessStartNs != key.start || err != nil ||
		tm.deferredMap.Lookup(key.pid, &request) != nil || request.State == 2 {
		return
	}
	request.ExpiresNs = min(request.ExpiresNs, now)
	if err := tm.deferredMap.Update(key.pid, request, ebpf.UpdateExist); err != nil {
		tm.log.Printf("request to kill pid=%d not ended: %v", key.pid, err)
	}
}
