//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/cilium/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
	"golang.org/x/sys/unix"
)

// errPidfdFallback marks an immediate-kill attempt that could not be carried
// out SAFELY (no pidfd support, no identity to verify, verification input
// unreadable or mismatched). Callers fall back to the deferred kernel request,
// which re-verifies the exact start_boottime in-kernel before signalling.
var errPidfdFallback = errors.New("immediate pidfd kill unavailable")

// pidfdSupported probes pidfd_open (Linux ≥ 5.3) and pidfd_send_signal
// (≥ 5.1) against the agent's own process with signal 0 (no delivery).
func pidfdSupported() bool {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }() // read-only pidfd
	return unix.PidfdSendSignal(fd, 0, nil, 0) == nil
}

// killVerifiedPidfd delivers SIGKILL to evt's process only if it is provably
// the same process that produced the event:
//
//  1. pidfd_open pins the process currently holding the PID.
//  2. /proc/<pid>/stat starttime is read.
//  3. A signal-0 probe via the pidfd succeeds → the pinned process still holds
//     the PID (a zombie still does), so the stat read in (2) described it.
//  4. starttime must equal the event's process_start_ns (USER_HZ precision).
//  5. pidfd_send_signal(SIGKILL) targets the pinned process, never a number.
//
// held is the stat opened earlier, nil to open it now: it stays that of the
// process it was opened for, and reads as an error once that one is gone.
//
// Protection checks (pid<=1, self, protected set) are the caller's job and
// run before this.
func killVerifiedPidfd(pid uint32, startNs uint64, held *os.File) error {
	if startNs == 0 {
		return fmt.Errorf("%w: event has no process start time", errPidfdFallback)
	}
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("%w: %w", errProcessExited, err)
		}
		return fmt.Errorf("%w: pidfd_open: %v", errPidfdFallback, err)
	}
	defer func() { _ = unix.Close(fd) }() // read-only pidfd
	if pidfdExited(fd) {
		return fmt.Errorf("%w: not reaped yet", errProcessExited) // a signal to it would be taken
	}
	var stat []byte
	if held != nil {
		stat, err = io.ReadAll(io.NewSectionReader(held, 0, math.MaxInt64))
	} else {
		stat, err = ReadProcessFile(procDir("/proc", pid) + "/stat")
	}
	if err != nil {
		// Reaped between pidfd_open and the read: the pinned process is gone.
		if errors.Is(unix.PidfdSendSignal(fd, 0, nil, 0), unix.ESRCH) {
			return fmt.Errorf("%w: %w", errProcessExited, unix.ESRCH)
		}
		return fmt.Errorf("%w: read stat: %w", errPidfdFallback, err)
	}
	if err := unix.PidfdSendSignal(fd, 0, nil, 0); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("%w: %w", errProcessExited, err)
		}
		return fmt.Errorf("%w: liveness probe: %v", errPidfdFallback, err)
	}
	if err := verifyStartTime(stat, startNs); err != nil {
		// A mismatch is refused here. The deferred path still gets the event:
		// the kernel compares exact ns identity, so a reused PID is rejected
		// there too (-3), while a clock-unit/time-namespace skew does not
		// silently disable termination.
		return fmt.Errorf("%w: %v", errPidfdFallback, err)
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("%w: %w", errProcessExited, err)
		}
		return fmt.Errorf("pidfd_send_signal: %w", err)
	}
	return nil
}

// pidfdExited reports whether the process of fd has ended, reaped or not.
func pidfdExited(fd int) bool {
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
	return err == nil && n > 0
}

// processEnded reports whether no process has the number pid, or one that has ended.
func processEnded(pid uint32) bool {
	fd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return errors.Is(err, unix.ESRCH) // else it is asked again
	}
	defer func() { _ = unix.Close(fd) }() // read-only pidfd
	return pidfdExited(fd)
}

// killOrder is a userspace Kill of the process of evt: by a Kill policy, or by
// the kill chain that evt completed (policy 0).
type killOrder struct {
	evt      TraceEvent
	policyID uint32
	policy   EnforcementPolicy // as it matched when the kill was ordered
	chain    *tracefilter.CorrelationRule
	stat     *os.File // the stat of the process, once awaitStat has it open
	asked    bool     // the kernel was asked too, and that request got the entry of evt
}

// sameSource reports whether o and other are of one policy, or of kill chains
// with one definition, also one made again under another ID: a waiting kill of a
// chain that changed since is left out, so it cannot stand for the kill of the
// chain in force.
func (o killOrder) sameSource(other killOrder) bool {
	return o.policyID == other.policyID &&
		(o.chain == other.chain || o.chain != nil && other.chain != nil && sameChain(o.chain, other.chain))
}

// procKey names a process: its start time tells a reused PID apart.
type procKey struct {
	pid   uint32
	start uint64
}

// loadWait is the kills of one process that wait for the end of the load of its
// program: none of it has run and its environment cannot be read yet.
type loadWait struct {
	kills []killOrder // one for each policy and chain
	loads int         // the different loads the process was found in
	found uint64      // when it was last found loading, CLOCK_MONOTONIC
	seen  uint64      // when awaitLoad saw it loaded since, 0 when it did not
}

// maxLoadsWaited is how many different loads of one process its kills wait for.
// A daemon that starts is met in one, or two behind systemd-executor. A process
// met in more runs one program after the other and is killed as it is.
const maxLoadsWaited = 3

// userspaceKill terminates the process behind a userspace-matched Kill
// decision and records the outcome in the enforcement log. Order:
// protection guards → verified pidfd kill → deferred kernel request.
//
// It runs in a ring reader. The walk of the configured paths and the checks of
// a process that names a protected binary read files, so they run beside the
// reader (boundedChecks); such a kill that outlasts the wait is "requested" in
// the event and gets its outcome in the log when the checks answer.
func (tm *TraceManager) userspaceKill(evt *TraceEvent, policyID uint32) {
	tm.killUnlessProtected(evt, policyID, nil)
}

// killUnlessProtected is userspaceKill for a policy or, with chain, for a kill
// chain.
func (tm *TraceManager) killUnlessProtected(evt *TraceEvent, policyID uint32, chain *tracefilter.CorrelationRule) {
	order := killOrder{evt: *evt, policyID: policyID, policy: tm.policyEngine.version(policyID), chain: chain}
	if protectedAtEvent(evt) {
		tm.deliverKill(&order, "it was one when it did this")
		evt.SignalOutcome = order.evt.SignalOutcome
		return
	}
	proc := tm.proc()
	// Without an answer in time, the leads of the last refresh stand.
	tm.checks.run(0, func() { tm.protected.refreshExeLeads(proc) })
	reason, verify := tm.protected.protectedByLinks(proc, evt.PID, os.Getpid(), evt.Comm)
	if !verify {
		tm.deliverKill(&order, reason)
		evt.SignalOutcome = order.evt.SignalOutcome
		return
	}
	key := procKey{evt.PID, evt.ProcessStartNs}
	switch tm.checks.run(evt.PID, func() { tm.judgeKills(key, &order, order.evt.Comm) }) {
	case checkDone:
		evt.SignalOutcome = order.evt.SignalOutcome
	case checkPending:
		evt.SignalOutcome = "requested"
		tm.logProcess(evt, policyID, "userspace kill pid=%d policy=%d waits for the protection check", evt.PID, policyID)
	case checkRefused:
		err := errors.New("not killed: earlier protection checks have not answered")
		evt.SignalOutcome = "failed"
		tm.logProcess(evt, policyID, "userspace kill pid=%d policy=%d failed: %v", evt.PID, policyID, err)
		tm.policyEngine.RecordSignalOutcome(policyID, *evt, err)
	}
}

// protectedAtEvent reports whether a protected process did what evt tells, as
// root. Since then it may have switched to the user who logs in, or to its own
// worker's, or run another program, and none of those did it. An exec is about
// the program that runs since, so the checks decide. They also do for what any
// other user did, except a setuid or setgid of a marked process, whatever it
// asks for: OpenSSH keeps the mark while it proves with setgid(0) and setuid(0)
// that root is gone.
func protectedAtEvent(evt *TraceEvent) bool {
	switch evt.EventType {
	case TraceExecve, TraceExecveat:
		return false
	case TraceSetuid, TraceSetgid:
		return evt.ExeVerified
	}
	return evt.ExeVerified && evt.UID == 0
}

// judgeKills runs the protection checks of a process for o (nil: for awaitLoad)
// and for the kills that wait: they are refused or delivered, or, while its
// program is being loaded, they wait on. The wait holds no place among the
// checks.
func (tm *TraceManager) judgeKills(key procKey, o *killOrder, comm string) {
	started, _ := monotonicNow()
	reason := tm.protected.protectedPIDReason(tm.proc(), key.pid, os.Getpid(), comm)
	tm.loadMu.Lock()
	w := tm.loading[key]
	if reason == reasonLoading && (w != nil || o != nil) {
		if w == nil {
			w = &loadWait{loads: 1}
			if tm.loading == nil {
				tm.loading = make(map[procKey]*loadWait)
			}
			tm.loading[key] = w
			go tm.awaitLoad(key, w, tm.stopped)
		}
		// These checks began after it was seen loaded, or the event is from after
		// it was last found loading: none of a program runs during its load, so
		// this is another load.
		if w.found != 0 && (w.seen != 0 && started > w.seen || o != nil && o.evt.MonotonicNs > w.found) {
			w.loads++
			w.seen = 0
		}
		w.found, _ = monotonicNow()
		if w.loads <= maxLoadsWaited {
			queued := false
			if o != nil {
				o.evt.SignalOutcome = "requested"
				if queued = !slices.ContainsFunc(w.kills, o.sameSource); queued {
					w.kills = append(w.kills, *o)
				} else {
					tm.policyEngine.RecordSignalCoalesced(o.policyID, o.evt)
				}
			}
			tm.loadMu.Unlock()
			if queued {
				tm.logProcess(&o.evt, o.policyID, "userspace kill pid=%d policy=%d waits until the program is loaded", o.evt.PID, o.policyID)
			}
			return
		}
		reason = "" // one program after the other is no daemon that starts
	}
	var waited []killOrder
	if w != nil {
		waited = w.kills
		delete(tm.loading, key)
	}
	tm.loadMu.Unlock()
	for i := range waited {
		tm.deliverLate(&waited[i], reason)
	}
	if o != nil {
		tm.deliverLate(o, reason)
	}
}

// awaitLoad looks at a process until the kernel has loaded its program, or it is
// gone, and then has it checked for the kills that wait. Between two looks it
// holds no thread.
func (tm *TraceManager) awaitLoad(key procKey, w *loadWait, stopped <-chan struct{}) {
	dir := procDir(tm.proc(), key.pid)
	// The memory map of the load waited for. It stays with that program: once
	// another one replaces it, it reads empty, however short the first one ran.
	var held *os.File
	var counted int // the loads counted before it was opened
	defer func() { _ = held.Close() }()
	for wait := identityRetryWait; ; wait = min(2*wait, identitySlowLoadWait) {
		select {
		case <-stopped:
			tm.loadMu.Lock()
			if tm.loading[key] == w {
				delete(tm.loading, key)
			}
			tm.loadMu.Unlock()
			return
		case <-time.After(wait):
		}
		if held == nil {
			tm.loadMu.Lock()
			counted = w.loads
			tm.loadMu.Unlock()
		}
		if stillBeingLoaded(dir) {
			if held == nil {
				held, _ = OpenProcessFile(filepath.Join(dir, "maps"))
				continue
			}
			if !replaced(held) {
				continue
			}
		}
		_ = held.Close()
		held = nil
		tm.loadMu.Lock()
		current := tm.loading[key] == w
		// Marked as seen loaded, the next load found counts as another one. Not so when
		// an event of a program that ran between has counted it since the look began.
		if w.seen == 0 && w.loads == counted {
			w.seen, _ = monotonicNow()
		}
		tm.loadMu.Unlock()
		if !current {
			return // answered meanwhile
		}
		done := make(chan struct{})
		if tm.checks.run(key.pid, func() {
			defer close(done)
			tm.judgeKills(key, nil, "") // the comm counts for kernel threads, which load nothing
		}) != checkRefused {
			<-done
		}
	}
}

// stillBeingLoaded reports whether the process under dir runs a program with no
// start of its code yet, as readProcIdentityOnce tells a load. It reads nothing
// from a disk.
func stillBeingLoaded(dir string) bool {
	_, err := os.Readlink(filepath.Join(dir, "exe"))
	p := programAt(dir)
	return err == nil && p.startTicks != 0 && p.startCode == 0
}

// replaced reports whether the program of the held memory map is gone: the map
// reads empty once no process runs on it.
func replaced(held *os.File) bool {
	var b [1]byte
	n, err := held.ReadAt(b[:], 0)
	return n == 0 && errors.Is(err, io.EOF)
}

// deliverLate is deliverKill after checks that can take as long as a program
// takes to load: a policy or chain that is gone by then kills no more.
func (tm *TraceManager) deliverLate(o *killOrder, reason string) {
	if why := tm.withdrawn(o); reason == "" && why != "" {
		err := errors.New("not killed: " + why)
		o.evt.SignalOutcome = "failed"
		tm.logProcess(&o.evt, o.policyID, "userspace kill pid=%d policy=%d left out: %v", o.evt.PID, o.policyID, err)
		if o.asked {
			return
		}
		tm.policyEngine.RecordSignalOutcome(o.policyID, o.evt, err)
		return
	}
	tm.deliverKill(o, reason)
}

// withdrawn says why the policy or chain of o no longer kills, "" when it does.
func (tm *TraceManager) withdrawn(o *killOrder) string {
	if o.chain == nil {
		if tm.policyEngine.killsNow(o.policy) {
			return ""
		}
		return "the policy was disabled, deleted or changed to kill no more"
	}
	if loaded := tm.correlation.Load(); loaded != nil {
		rules := (*loaded)[len(*loaded)-1].rules
		if slices.ContainsFunc(rules, func(r *tracefilter.CorrelationRule) bool { return sameChain(r, o.chain) }) {
			return ""
		}
	}
	return "the kill chain was changed, disabled or deleted"
}

// deliverKill kills the process of o unless reason says it is protected, and
// puts the outcome on its event.
func (tm *TraceManager) deliverKill(o *killOrder, reason string) {
	evt, policyID := &o.evt, o.policyID
	if reason != "" {
		err := fmt.Errorf("refusing to kill protected process: %s", reason)
		evt.SignalOutcome = "failed"
		tm.logProcess(evt, policyID, "userspace kill pid=%d policy=%d refused: %v", evt.PID, policyID, err)
		tm.policyEngine.RecordSignalOutcome(policyID, *evt, err)
		return
	}
	if outcome := tm.killedAlready(o); outcome != "" {
		evt.SignalOutcome = outcome
		tm.policyEngine.RecordSignalCoalesced(policyID, *evt)
		return
	}
	if tm.pidfdOK {
		err := killVerifiedPidfd(evt.PID, evt.ProcessStartNs, o.stat)
		if err == nil {
			evt.SignalOutcome = "accepted"
			tm.logProcess(evt, policyID, "userspace kill pid=%d policy=%d delivered via verified pidfd", evt.PID, policyID)
			if first := tm.killedMeanwhile(evt, policyID); first || !o.asked {
				tm.policyEngine.RecordSignalOutcome(policyID, *evt, nil)
			}
			return
		}
		if o.asked {
			tm.logProcess(evt, policyID, "userspace kill pid=%d policy=%d ended: %v", evt.PID, policyID, err)
			return
		}
		if errors.Is(err, unix.EAGAIN) && tm.killWhenReadable(*o) {
			evt.SignalOutcome = "requested"
			tm.logProcess(evt, policyID, "userspace kill pid=%d policy=%d waits for a file of the process or its next traced call", evt.PID, policyID)
			return
		}
		if !errors.Is(err, errPidfdFallback) {
			evt.SignalOutcome = "failed"
			tm.logProcess(evt, policyID, "userspace kill pid=%d policy=%d failed: %v", evt.PID, policyID, err)
			tm.policyEngine.RecordSignalOutcome(policyID, *evt, err)
			return
		}
		tm.logProcess(evt, policyID, "userspace kill pid=%d policy=%d: %v; falling back to deferred kernel request", evt.PID, policyID, err)
	}
	if err := tm.requestDeferredSignal(*evt, false); err != nil {
		tm.logProcess(evt, policyID, "userspace kill pid=%d policy=%d failed: %v", evt.PID, policyID, err)
		evt.SignalOutcome = "failed"
		if errors.Is(err, errDeferredExpired) {
			evt.SignalOutcome = "expired"
		}
		tm.policyEngine.RecordSignalOutcome(policyID, *evt, err)
		return
	}
	evt.SignalOutcome = "requested"
	tm.logProcess(evt, policyID, "deferred signal requested pid=%d policy=%d", evt.PID, policyID)
}

// maxHeldKills bounds the processes whose kill waits until their stat can be read. That happens
// only without a /proc of the agent's own. Each has a request in the kernel, which holds 4096
// (trace_deferred_signals): the rest is for the kills past this bound, whose requests last a second.
const maxHeldKills = 4096 - 256

// heldRetryWait is the longest time between two tries to open the stat of such a process, unless
// so many wait that all of them together would try more than about a thousand times a second.
const heldRetryWait = 250 * time.Millisecond

// killWhenReadable has o delivered beside the caller (awaitStat). Every kill of the process waits
// for the one stat. Until then the kernel is asked too, which needs no file: it kills at the next
// traced call of the process. false: neither can be had.
func (tm *TraceManager) killWhenReadable(o killOrder) bool {
	key := procKey{o.evt.PID, o.evt.ProcessStartNs}
	tm.heldMu.Lock()
	defer tm.heldMu.Unlock()
	waiting := tm.held[key]
	if slices.ContainsFunc(waiting, o.sameSource) {
		tm.policyEngine.RecordSignalCoalesced(o.policyID, o.evt)
		return true
	}
	waits := waiting != nil || len(tm.held) < maxHeldKills
	o.asked = tm.requestDeferredSignal(o.evt, waits) == nil
	if !waits {
		return o.asked
	}
	if tm.held == nil {
		tm.held = make(map[procKey][]killOrder)
	}
	tm.held[key] = append(waiting, o)
	if waiting == nil {
		go tm.awaitStat(key, tm.stopped)
	}
	return true
}

// awaitStat tries to open the stat of a process until it can, the process has ended or no policy
// or chain kills it any more, and then delivers the kills that wait. The first try has begun to
// break a lease on the file, which ends after fs.lease-break-time or, taken anew each time, never.
func (tm *TraceManager) awaitStat(key procKey, stopped <-chan struct{}) {
	var stat *os.File
	for wait := identityRetryWait; stat == nil; {
		select {
		case <-stopped:
			tm.heldMu.Lock()
			delete(tm.held, key)
			tm.heldMu.Unlock()
			return
		case <-time.After(wait):
		}
		tm.heldMu.Lock()
		waiting := len(tm.held)
		tm.heldMu.Unlock()
		wait = min(2*wait, max(heldRetryWait, time.Duration(waiting)*time.Millisecond))
		if processEnded(key.pid) || !tm.stillKills(key) {
			break
		}
		stat, _ = OpenProcessFile(procDir("/proc", key.pid) + "/stat")
	}
	defer func() { _ = stat.Close() }() // nothing was written
	tm.heldMu.Lock()
	orders := tm.held[key]
	delete(tm.held, key)
	tm.heldMu.Unlock()
	for i := range orders {
		orders[i].stat = stat
		tm.deliverLate(&orders[i], "")
	}
	tm.expireRequest(key)
}

// stillKills reports whether a policy or chain of the kills that wait for the process still does.
func (tm *TraceManager) stillKills(key procKey) bool {
	tm.heldMu.Lock()
	orders := slices.Clone(tm.held[key])
	tm.heldMu.Unlock()
	return slices.ContainsFunc(orders, func(o killOrder) bool { return tm.withdrawn(&o) == "" })
}

// logProcess writes a line about evt's process at most once in repeatWindow for
// each policy, process and line, with the number left out before it. A line for
// every event would feed a policy that matches the journal daemon.
func (tm *TraceManager) logProcess(evt *TraceEvent, policyID uint32, format string, args ...any) {
	first, left := tm.processLines.note(repeatKey{policyID: policyID, pid: evt.PID, start: evt.ProcessStartNs, line: format}, time.Now())
	if !first {
		return
	}
	if left > 0 {
		format += " (%d more like it left out)"
		args = append(args, left)
	}
	tm.log.Printf(format, args...)
}

// proc is where /proc is mounted.
func (tm *TraceManager) proc() string {
	if tm.procRoot == "" {
		return "/proc"
	}
	return tm.procRoot
}

// syncProtectedImages brings trace_protected_images to the trusted file set of
// the last scan: the paths of the set, the images of the processes it
// verified and the files PID 1 holds open. Keys are added before stale ones
// are deleted, so no trusted image is missing while the map is swapped. A
// failure leaves the map as it is (an exec of an image that is missing drops
// the entry, the safe direction). Owned by protectedRefreshLoop, like the
// tgid state.
func (tm *TraceManager) syncProtectedImages() {
	m := tm.protectedImagesMap
	if m == nil {
		return
	}
	want := tm.protected.kernelImages(tm.proc(), tm.protectedVerified)
	withLoginUID(tm.proc(), want)
	have := make(map[protectedImageKey]protectedImage, len(want))
	var key protectedImageKey
	var image protectedImage
	iter := m.Iterate()
	for iter.Next(&key, &image) {
		have[key] = image
	}
	if err := iter.Err(); err != nil {
		tm.log.Printf("protected-process image map read: %v; reconciling against own writes", err)
		have = maps.Clone(tm.protectedImages)
	}
	err := applyProtectedImages(have, want,
		func(k protectedImageKey, v protectedImage) error { return m.Update(k, v, ebpf.UpdateAny) },
		func(k protectedImageKey) error {
			if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return err
			}
			return nil
		})
	switch {
	case err == nil:
		tm.protectedImagesErr = ""
	case err.Error() != tm.protectedImagesErr:
		// Once per distinct failure: the refresh repeats it every 5 s.
		tm.protectedImagesErr = err.Error()
		tm.log.Printf("protected-process image map update: %v", err)
	}
	tm.protectedImages = want
}

// bootTicksNow is the current CLOCK_BOOTTIME in USER_HZ ticks, the unit of
// the kernel map values (task start_boottime / 10 ms).
func bootTicksNow() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return startNsToTicks(u64FromInt64(ts.Nano())), nil
}

// protectedChangeGap is the shortest time between two refreshes that file
// changes start: each reads every trusted path, and anyone who can rename a file
// with a protected name in a watched directory starts one.
const protectedChangeGap = time.Second

// protectedTickEvery is how often the protected set is rescanned.
var protectedTickEvery = 5 * time.Second

// protectedRefreshLoop mirrors the protected set into trace_protected_tgids
// so the kernel kill paths (enforce_check, check_deferred_signal) skip those
// processes too. The kernel also inserts children forked by a
// protected process (and by PID 1) at fork, keeps an entry across exec only
// for a trusted image (trace_protected_images), drops it at the exit of setuid,
// setreuid and setresuid when a child gives up root without an exec, and at
// exit; the refresh verifies what the kernel inherited and removes the rest.
// The first sync runs synchronously in Start (runProtectedSelfCheck). A change
// to a file that could be a trusted image refreshes the image set between two
// ticks, at most once per protectedChangeGap: the last change of a burst is
// applied up to that much late. Directories of those files that did not exist,
// or were moved, are watched again before each refresh.
func (tm *TraceManager) protectedRefreshLoop(done <-chan struct{}) {
	defer tm.wg.Done()
	ticker := time.NewTicker(protectedTickEvery)
	defer ticker.Stop()
	var watch *imageWatch
	var changed <-chan struct{}
	if tm.protectedImagesMap != nil {
		w, err := watchProtectedImages(tm.protected, tm.proc())
		if err != nil {
			tm.log.Printf("protected-process image watch unavailable: %v (the image set refreshes every 5 s)", err)
		} else {
			defer w.Close()
			watch, changed = w, w.changed
		}
	}
	var lastChange time.Time
	var later <-chan time.Time // the refresh a change inside the gap waits for
	refreshChange := func() {
		tm.refreshOnChange(watch)
		lastChange = time.Now()
	}
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			tm.refreshOnTick(watch)
		case <-changed:
			if later != nil {
				continue // the timer's refresh runs after this change
			}
			if wait := protectedChangeGap - time.Since(lastChange); wait > 0 {
				later = time.After(wait)
				continue
			}
			refreshChange()
		case <-later:
			later = nil
			refreshChange()
		}
	}
}

// refreshOnTick is the periodic refresh: directories of trusted files that were
// not watched are watched again first, so a file that appears in one is seen by
// the sync that follows and by the watch after it.
func (tm *TraceManager) refreshOnTick(watch *imageWatch) {
	if watch != nil {
		watch.rearm()
	}
	if _, err := tm.syncProtectedTGIDs(); err != nil {
		tm.log.Printf("protected-process scan failed: %v", err)
	}
}

// refreshOnChange follows a change of a file that could be a trusted image: the
// image set alone, at once. The leads are walked again first, so the directory
// a retargeted symlink leads to is watched by the rearm that follows, and a
// directory that was moved or removed is watched again.
func (tm *TraceManager) refreshOnChange(watch *imageWatch) {
	tm.protected.refreshExeLeads(tm.proc())
	if watch != nil {
		watch.rearm()
	}
	tm.syncProtectedImages()
}

// syncProtectedTGIDs rescans /proc and reconciles trace_protected_tgids with
// the result, then refills the kernel's fork-insert budget. Returns how many
// processes the protected set matched; the entries the map holds afterwards
// are len(tm.protectedTGIDs).
func (tm *TraceManager) syncProtectedTGIDs() (int, error) {
	// Objects built with the start-time ABI store the USER_HZ start ticks and
	// the kernel compares them with the task's start_boottime, so a PID reused
	// between refreshes never inherits protection. Older objects (1-byte value)
	// get the presence flag they expect.
	withStart := tm.protectedMap.ValueSize() == 8
	// Taken before the scan: an entry the kernel inserted for a process that
	// started later may be missing from the scan and is left for the next one.
	scanStart, err := bootTicksNow()
	if err != nil {
		withStart = false // no guard possible: fall back to the scan alone
	}
	tm.protected.refreshExeLeads(tm.proc())
	tgids, notes, err := tm.protected.scanProtectedTGIDs(tm.proc(), os.Getpid())
	if err != nil {
		return 0, err
	}
	tm.noteUntrusted(notes.untrusted)
	matched := len(tgids)
	defer func() { tm.protectedCount.Store(i32FromInt(len(tm.protectedTGIDs))) }()
	// Images first: an entry the refresh writes below must not meet an exec
	// whose image the kernel does not know yet.
	tm.protectedVerified = tgids
	tm.syncProtectedImages()
	if len(tgids) > maxProtectedTGIDs {
		if !tm.protectedOverflowLogged {
			tm.protectedOverflowLogged = true
			tm.log.Printf("protected-process set has %d entries, kernel map holds %d; extra entries rely on the userspace guard", len(tgids), maxProtectedTGIDs)
		}
		tgids = keepImportant(tgids, maxProtectedTGIDs)
	}
	want := make(map[uint32]uint64, len(tgids))
	scanned := make(map[uint32]protectedTGID, len(tgids))
	for _, p := range tgids {
		v := uint64(1)
		if tm.protectedMap.ValueSize() == 8 {
			v = p.startTicks
		}
		want[p.tgid] = v
		scanned[p.tgid] = p
	}
	// Reconcile against the map itself, not our own writes: the kernel adds
	// and removes entries between refreshes.
	have, err := readProtectedMap(tm.protectedMap)
	if err != nil {
		tm.log.Printf("protected-process map read: %v; reconciling against own writes", err)
		have = maps.Clone(tm.protectedTGIDs)
	}
	// A process that could not be read to the end keeps the entry it has.
	for _, tgid := range notes.unsettled {
		if v, ok := have[tgid]; ok {
			want[tgid] = v
		}
	}
	del, put := reconcileProtectedEntries(have, want, scanStart, withStart)
	// Remove first so the map never exceeds max_entries during the swap.
	for _, tgid := range del {
		if err := tm.protectedMap.Delete(tgid); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			tm.log.Printf("protected-process map delete %d: %v", tgid, err)
			continue
		}
		delete(have, tgid)
	}
	for tgid, v := range put {
		if beforeProtectedPut != nil {
			beforeProtectedPut(tgid)
		}
		var err error
		if tm.protectedMap.ValueSize() == 8 {
			err = tm.protectedMap.Update(tgid, v, ebpf.UpdateAny)
		} else {
			err = tm.protectedMap.Update(tgid, uint8(1), ebpf.UpdateAny)
		}
		if err != nil {
			tm.log.Printf("protected-process map update %d: %v", tgid, err)
			continue
		}
		// The exec, exit and setuid hooks of the kernel see only an entry that
		// exists. A process that exec'd another image, exited or gave up root
		// after the scan met none, and the write put its entry back: check it
		// now. commit_creds changes the credentials before sys_exit of set*uid
		// runs, so either that hook sees the entry and drops it, or this read
		// sees the new UIDs.
		if !protectedStillRuns(tm.proc(), scanned[tgid]) {
			derr := tm.protectedMap.Delete(tgid)
			if derr == nil || errors.Is(derr, ebpf.ErrKeyNotExist) {
				delete(have, tgid) // when the put replaced another value, have still holds it
				continue
			}
			tm.log.Printf("protected-process map delete %d: %v", tgid, derr)
		}
		have[tgid] = v
	}
	tm.protectedTGIDs = have
	tm.updateProtectedBudget(len(have))
	return matched, nil
}

// noteUntrusted logs each path an account other than root can write when it is
// first seen, and forgets the ones that were fixed, so a path that is made
// writable again is logged again. Owned by protectedRefreshLoop, like the tgid
// state.
func (tm *TraceManager) noteUntrusted(paths []string) {
	now := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		now[p] = struct{}{}
		if _, seen := tm.protectedUntrusted[p]; !seen {
			tm.log.Printf("%s can be written by an account other than root, so the protected process that runs from it is not protected: %s", p, untrustedHint(p))
		}
	}
	tm.protectedUntrusted = now
}

// disableInheritWithoutExec turns fork inheritance off when the fork probe is
// about to attach and the exec probe is not linked: a child would keep its
// entry through any exec. Fork attaches after this point, so nothing was
// inherited yet; the budget stays 0 from now on. Start calls it before each
// probe.
func (tm *TraceManager) disableInheritWithoutExec(probe string) {
	if probe != "sched_process_fork" || !tm.execKeep || slices.Contains(tm.linkNames, "sched_process_exec") {
		return
	}
	tm.execKeep = false
	tm.updateProtectedBudget(len(tm.protectedTGIDs))
	tm.log.Printf("sched_process_exec is not attached: children of protected processes are not inherited")
}

// updateProtectedBudget writes the kernel's fork-insert budget and its limit for
// the next refresh period, and reports inserts the kernel refused since the
// last one. The limit goes first: the kernel gives units back up to it, so a
// lower budget never meets a higher limit. An object whose budget map has two
// slots has no limit and gives nothing back, and its budget stays 0 (no exec
// keep), so the limit slot is skipped there.
func (tm *TraceManager) updateProtectedBudget(entries int) {
	if tm.protectedBudgetMap == nil {
		return
	}
	budget := protectedInheritBudget(entries, tm.execKeep)
	for _, slot := range []uint32{protectedLimitSlot, protectedBudgetSlot} {
		if slot >= tm.protectedBudgetMap.MaxEntries() {
			continue
		}
		if err := tm.protectedBudgetMap.Update(slot, budget, ebpf.UpdateAny); err != nil {
			tm.log.Printf("protected-process fork budget update (slot %d): %v", slot, err)
		}
	}
	var refused int64
	if err := tm.protectedBudgetMap.Lookup(protectedRefusedSlot, &refused); err != nil || refused < 0 {
		return
	}
	if prev := tm.protectedRefused.Swap(uint64(refused)); uint64(refused) > prev {
		tm.log.Printf("protected-process map: %d fork inheritances refused since start (map %d/%d, next budget %d); those children are protected from the next refresh", refused, entries, maxProtectedTGIDs, budget)
	}
}

// readProtectedMap returns the content of trace_protected_tgids, whichever
// value ABI the object uses (8-byte start ticks or the 1-byte legacy flag).
func readProtectedMap(m kernelMap) (map[uint32]uint64, error) {
	out := make(map[uint32]uint64)
	var tgid uint32
	iter := m.Iterate()
	if m.ValueSize() == 8 {
		var v uint64
		for iter.Next(&tgid, &v) {
			out[tgid] = v
		}
	} else {
		var v uint8
		for iter.Next(&tgid, &v) {
			out[tgid] = uint64(v)
		}
	}
	return out, iter.Err()
}
