//go:build linux

package ebpf

import (
	"cmp"
	"errors"
	"fmt"
	"log"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// lsmObjectName is the BPF-LSM object, shipped next to wafio_trace.o.
const lsmObjectName = "wafio_lsm.o"

// kernelSymbolsPath names the functions of the running kernel. lsmHookFunction is one
// that every kernel built with BPF-LSM has, lsmCoreFunction one that it has without it:
// a table that lacks that one (masked in a container) says nothing.
const (
	kernelSymbolsPath = "/proc/kallsyms"
	lsmHookFunction   = "bpf_lsm_bprm_check_security"
	lsmCoreFunction   = "security_file_open"
)

// loadLSMObject is replaced in tests.
var loadLSMObject = loadLSM

// lsmRetry is how long a write that failed waits for its next try.
var lsmRetry = time.Second

const (
	lsmMapCtl   = "wafio_lsm_ctl"
	lsmMapSlots = "wafio_lsm_slots"
	lsmMapStats = "wafio_lsm_stats"

	lsmMapArmTask   = "wafio_lsm_arm_task"
	lsmMapArmCgroup = "wafio_lsm_arm_cgroup"
	lsmMapArmUntil  = "wafio_lsm_arm_until"
)

// lsmMapNames and lsmMapPaths are the maps of each set of tables.
var (
	lsmMapNames = [lsmSets]string{"wafio_lsm_names", "wafio_lsm_names2"}
	lsmMapPaths = [lsmSets]string{"wafio_lsm_paths", "wafio_lsm_paths2"}
)

// lsmPrograms are the programs of wafio_lsm.o. Each is optional: a kernel that
// refuses one (bpf_d_path in exec and open needs 5.11) keeps the others.
var lsmPrograms = []string{
	"wafio_lsm_exec", "wafio_lsm_open", "wafio_lsm_create", "wafio_lsm_truncate",
	"wafio_lsm_connect", "wafio_lsm_send", "wafio_lsm_module_file", "wafio_lsm_module_data", "wafio_lsm_bpf",
	"wafio_lsm_unlink", "wafio_lsm_rmdir", "wafio_lsm_rename", "wafio_lsm_link", "wafio_lsm_symlink", "wafio_lsm_chmod", "wafio_lsm_chown", "wafio_lsm_socket",
}

// lsmMaps is the loaded LSM object.
type lsmMaps struct {
	coll       *ebpf.Collection
	attached   []string // program names, in the order of links
	ctl, slots lsmMap
	stats      *ebpf.Map
	// arms of correlation chains: by tgid, by cgroup, and the latest expiry.
	armTask, armCgroup, armUntil lsmMap
	// waitForHooks returns once every hook that ran at the call has ended.
	waitForHooks func() error

	mu       sync.Mutex  // one writer at a time, for moments only; guards the fields below
	links    []link.Link // nil: stopped
	armEnd   uint64      // the latest arm expiry written to armUntil
	arms     map[lsmArmKey]map[string]lsmArmEntry
	written  lsmCtl // the control as last written
	sets     [lsmSets]lsmSet
	last     *lsmTables    // in force, nil before the first write
	next     *lsmTables    // to follow them once the other set is free or the write works, nil for none
	failed   bool          // a write failed and next is tried again
	wrote    bool          // tables have come into force at least once
	stuck    bool          // the last wait for the hooks failed
	retry    *time.Timer   // runs that try
	busy     chan struct{} // closed once no hook reads the other set, nil when none does
	policies []uint32      // Kill policies with a hook whose program is attached

	trim   *time.Timer // runs trimArms
	trimAt uint64      // the arm expiry it is set for, 0 when it is not set
}

// lsmSet is the names and the paths of one set of tables, and what the agent put there.
type lsmSet struct {
	names, paths lsmMap
	names0       map[[lsmNameLen]byte]struct{}
	paths0       map[string]struct{}
}

// lsmMap is the part of a map the agent uses.
type lsmMap interface {
	Update(key, value any, flags ebpf.MapUpdateFlags) error
	Delete(key any) error
	Lookup(key, valueOut any) error
}

// lsmProgramHook is the hook index of each program.
var lsmProgramHook = map[string]int{
	"wafio_lsm_exec": lsmHookExec, "wafio_lsm_open": lsmHookOpen, "wafio_lsm_create": lsmHookOpen,
	"wafio_lsm_truncate": lsmHookOpen, "wafio_lsm_connect": lsmHookConnect, "wafio_lsm_send": lsmHookSend,
	"wafio_lsm_module_file": lsmHookModuleFile, "wafio_lsm_module_data": lsmHookModuleData, "wafio_lsm_bpf": lsmHookBPF,
	"wafio_lsm_unlink": lsmHookUnlink, "wafio_lsm_rmdir": lsmHookUnlink, "wafio_lsm_rename": lsmHookRename,
	"wafio_lsm_link": lsmHookRename, "wafio_lsm_symlink": lsmHookRename,
	"wafio_lsm_chmod": lsmHookChmod, "wafio_lsm_chown": lsmHookChown, "wafio_lsm_socket": lsmHookSocket,
}

// planKernelLSM is planLSM, and tells a kernel that was built without BPF-LSM from one
// that was booted without it.
func planKernelLSM(listPath, symbolsPath string) lsmPlan {
	plan := planLSM(listPath)
	if plan.State != LSMStateKernelLacksBPF {
		return plan
	}
	table, err := os.Open(symbolsPath)
	if err != nil {
		return plan
	}
	defer func() { _ = table.Close() }() // read only
	found, err := kernelFunctions(table, []string{lsmHookFunction, lsmCoreFunction})
	if err == nil && found[lsmCoreFunction] && !found[lsmHookFunction] {
		return lsmPlan{State: LSMStateKernelUnsupported,
			Note: "this kernel was built without BPF-LSM: Kill policies kill but do not deny the operation"}
	}
	return plan
}

// startLSM looks at the kernel once and has wafio_lsm.o attached where Kill blocking is
// wanted. Called by Start with tm.mu held.
func (tm *TraceManager) startLSM() {
	tm.lsmPlan = planKernelLSM(kernelLSMListPath, kernelSymbolsPath)
	tm.lsmState = tm.lsmPlan.idle()
	// Have the table of open files at its full size: the kernel lets every hook that runs end
	// before it makes it larger, and each open of the agent waits for that.
	if fd, err := unix.FcntlInt(uintptr(tm.coll.Maps[traceMapConfig].FD()), unix.F_DUPFD_CLOEXEC, 1023); err == nil {
		_ = unix.Close(fd)
	}
	if tm.cfg.KillBlockingWanted(tm.killBlocking) {
		tm.wantLSM()
	}
}

// wantLSM has followLSM load and attach wafio_lsm.o when the kernel runs BPF-LSM. A
// failure is logged and reported in the status, never returned: Kill then only kills.
// Called with tm.mu held.
func (tm *TraceManager) wantLSM() {
	plan := tm.lsmPlan
	if plan.Note != "" {
		tm.log.Print(plan.Note)
	}
	if !plan.Attach {
		tm.lsmState = plan.State
		return
	}
	path := tm.lsmObjectPath()
	if _, err := os.Stat(path); err != nil {
		tm.lsmState = LSMStateMissing
		tm.log.Printf("BPF-LSM object %s not found (%v): Kill policies kill but do not deny the operation", path, err)
		return
	}
	tm.lsmWanted = true
	tm.followLSMLocked()
}

func (tm *TraceManager) lsmObjectPath() string {
	return filepath.Join(filepath.Dir(tm.cfg.ObjectPath), lsmObjectName)
}

func (tm *TraceManager) followLSMLocked() {
	if tm.lsmFollows.Load() == nil {
		done := make(chan struct{})
		tm.lsmFollows.Store(&done)
		go tm.followLSM()
	}
}

// followLSM attaches wafio_lsm.o and takes it off until it is as the last wish wants it,
// one after the other. The kernel can take seconds for either, and has every lock free
// meanwhile.
func (tm *TraceManager) followLSM() {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for {
		switch detach := tm.lsmDetach; {
		case detach != nil:
			tm.lsmDetach = nil
			tm.unlocked(func() {
				detach()
				// The probe for refused sends goes after the object that refuses them.
				tm.policyEngine.SetKillCandidateRouting(tm.writeKillRoutes)
			})
		case tm.lsmWanted:
			tm.attachLSM()
		default:
			close(*tm.lsmFollows.Swap(nil))
			return
		}
	}
}

func (tm *TraceManager) unlocked(slow func()) {
	tm.mu.Unlock()
	defer tm.mu.Lock()
	slow()
}

// attachLSM is the part of followLSM that attaches the object. Its tables are empty, so
// nothing is refused until they are written.
func (tm *TraceManager) attachLSM() {
	coll, path := tm.coll, tm.lsmObjectPath()
	// Copies, since Stop closes the trace object without waiting for this.
	protected, err := coll.Maps[traceMapProtected].Clone()
	var config *ebpf.Map
	if err == nil {
		config, err = coll.Maps[traceMapConfig].Clone()
	}
	var l *lsmMaps
	tm.unlocked(func() {
		if err == nil {
			l, err = loadLSMObject(path, protected, config, tm.log.Printf)
		}
		_, _ = protected.Close(), config.Close() // copies
	})
	if !tm.lsmWanted || tm.coll != coll {
		if l != nil { // no longer wanted, or of a run that ended
			tm.lsmDetach = l.stop()
		}
		return
	}
	tm.lsmWanted = false
	if err != nil {
		tm.lsmState = LSMStateFailed
		tm.log.Printf("BPF-LSM not attached: %v: Kill policies kill but do not deny the operation", err)
		return
	}
	tm.lsm.Store(l)
	tm.lsmState = tm.lsmPlan.State
	tm.log.Printf("BPF-LSM attached (%s, state %s): Kill policies deny the operation before the kill", strings.Join(l.attached, ", "), tm.lsmState)
	// With tm.mu free, since this takes the policy engine's lock: it writes the tables
	// from the policies in force, and has the probe for refused sends attached.
	tm.unlocked(func() { tm.policyEngine.SetKillCandidateRouting(tm.writeKillRoutes) })
	tm.dropUnwrittenLSM(l)
}

// lsmSettled waits until the object and its tables are as the last change wants them, or
// until limit (nil: none), and reports whether they are. Tables whose write failed are not
// waited for. It takes no hold of tm.mu, which Start and Stop keep for seconds.
func (tm *TraceManager) lsmSettled(limit <-chan time.Time) bool {
	for {
		var busy chan struct{}
		if done := tm.lsmFollows.Load(); done != nil {
			busy = *done
		}
		if l := tm.lsm.Load(); busy == nil && l != nil {
			l.mu.Lock()
			if l.next != nil {
				busy = l.busy
			}
			l.mu.Unlock()
		}
		if busy == nil {
			return true
		}
		select {
		case <-busy:
		case <-limit:
			return false
		}
	}
}

// SetKillBlocking takes the control plane's choice whether Kill policies and kill chains
// also deny in the kernel (nil: nobody chose, so the host's own setting holds) and has
// wafio_lsm.o attached or detached to match. It waits demandWait at most: what takes the
// kernel longer comes later. The kills are the trace object's, which is not touched. What
// came of it is lsm_state.
func (tm *TraceManager) SetKillBlocking(choice *bool) {
	if tm.switchLSM(choice) {
		tm.awaitDemand()
	}
}

// switchLSM has the object attached or detached as choice and the host's setting want, and
// reports whether there is something to do. An object that they do not want refuses
// nothing from here on.
func (tm *TraceManager) switchLSM(choice *bool) (changes bool) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	was := tm.cfg.KillBlockingWanted(tm.killBlocking)
	tm.killBlocking = choice
	switch {
	case !tm.running:
	case !tm.cfg.KillBlockingWanted(choice):
		if changes = tm.dropLSM(); changes {
			tm.log.Print("BPF-LSM detached: Kill policies kill but do not deny the operation")
		}
		tm.lsmState = tm.lsmPlan.idle()
	// Every push that says "on" tries a failed load again; the host's own setting is
	// tried when it comes into force, as at start.
	case tm.lsm.Load() == nil && (choice != nil || !was):
		tm.wantLSM()
		changes = tm.lsmWanted
	}
	return changes
}

// dropUnwrittenLSM detaches l when its tables were not written, so that no host is left
// with half of them. Called with tm.mu held for writing.
func (tm *TraceManager) dropUnwrittenLSM(l *lsmMaps) {
	if tm.lsm.Load() != l {
		return
	}
	l.mu.Lock()
	written := l.last != nil
	l.mu.Unlock()
	if written {
		return
	}
	tm.dropLSM()
	tm.lsmState = LSMStateFailed
	tm.log.Print("BPF-LSM detached, its tables were not written: Kill policies kill but do not deny the operation until blocking is turned on again")
}

// loadLSM loads the object at path with the trace object's protected set and
// configuration and attaches every program the kernel accepts.
func loadLSM(path string, protected, traceConfig *ebpf.Map, logf func(string, ...any)) (*lsmMaps, error) {
	if protected == nil || traceConfig == nil {
		return nil, errors.New("the trace object has no protected-process or config map, which the LSM programs need")
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", path, err)
	}
	ms := spec.Maps[traceMapProtected]
	if ms == nil {
		return nil, fmt.Errorf("%s has no %s map", path, traceMapProtected)
	}
	ms.MaxEntries = protected.MaxEntries()
	opts := ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{traceMapProtected: protected, traceMapConfig: traceConfig}}
	coll, dropped, err := createDroppingOptional(spec.Programs, lsmPrograms,
		func() (*ebpf.Collection, error) { return ebpf.NewCollectionWithOptions(spec, opts) })
	if err != nil {
		return nil, fmt.Errorf("create LSM collection: %w", err)
	}
	for name, why := range dropped {
		logf("BPF-LSM program %s not loaded: %v", name, why)
	}
	for _, name := range slices.Concat(lsmMapNames[:], lsmMapPaths[:],
		[]string{lsmMapCtl, lsmMapSlots, lsmMapStats, lsmMapArmTask, lsmMapArmCgroup, lsmMapArmUntil}) {
		if coll.Maps[name] == nil {
			coll.Close()
			return nil, fmt.Errorf("%s has no %s map", path, name)
		}
	}
	l := &lsmMaps{
		coll:         coll,
		ctl:          coll.Maps[lsmMapCtl],
		slots:        coll.Maps[lsmMapSlots],
		stats:        coll.Maps[lsmMapStats],
		armTask:      coll.Maps[lsmMapArmTask],
		armCgroup:    coll.Maps[lsmMapArmCgroup],
		armUntil:     coll.Maps[lsmMapArmUntil],
		waitForHooks: waitForHooks,
	}
	for set := range l.sets {
		l.sets[set] = newLSMSet(coll.Maps[lsmMapNames[set]], coll.Maps[lsmMapPaths[set]])
	}
	for _, name := range lsmPrograms {
		prog := coll.Programs[name]
		if prog == nil {
			continue
		}
		lk, err := link.AttachLSM(link.LSMOptions{Program: prog})
		if err != nil {
			logf("BPF-LSM program %s not attached: %v", name, err)
			continue
		}
		l.links = append(l.links, lk)
		l.attached = append(l.attached, name)
	}
	if len(l.links) == 0 {
		coll.Close()
		return nil, errors.New("no LSM program attached")
	}
	return l, nil
}

func newLSMSet(names, paths lsmMap) lsmSet {
	return lsmSet{names: names, paths: paths, names0: map[[lsmNameLen]byte]struct{}{}, paths0: map[string]struct{}{}}
}

// waitForHooks returns once every program that ran at the call has ended: the kernel waits
// for that when a map of maps changes, so that nothing uses the map it took out.
func waitForHooks() error {
	inner := &ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	in, err := ebpf.NewMap(inner)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.ArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1, InnerMap: inner})
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	return out.Update(uint32(0), in, ebpf.UpdateAny)
}

// stop ends what the object refuses, at once. detach takes it out of the kernel, which can
// take seconds.
func (l *lsmMaps) stop() (detach func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	links := l.links
	l.links = nil
	if l.trim != nil {
		l.trim.Stop()
	}
	if l.retry != nil {
		l.retry.Stop()
	}
	// The masks stay for the hooks that run. When the write fails, the detach ends it.
	l.written.Enabled = 0
	_ = l.ctl.Update(uint32(0), l.written, ebpf.UpdateAny)
	return func() {
		for _, lk := range links {
			_ = lk.Close() // detach; the kernel drops the link with its fd
		}
		l.coll.Close()
	}
}

// dropLSM ends what the attached object refuses, has followLSM detach it, and reports
// whether there was one. One that is still being loaded is not wanted any more. Called with
// tm.mu held for writing, which keeps Status away from the maps.
func (tm *TraceManager) dropLSM() bool {
	tm.lsmWanted = false
	l := tm.lsm.Swap(nil)
	if l != nil {
		tm.lsmDetach = l.stop()
		tm.followLSMLocked()
	}
	return l != nil
}

// stopLSM is dropLSM for the end of a run. It waits demandWait at most for the hooks that
// run, so that the trace still reads what they refuse. Called by Stop with tm.mu held.
func (tm *TraceManager) stopLSM() {
	tm.lsmState = ""
	l := tm.lsm.Load()
	if !tm.dropLSM() {
		return
	}
	ended := make(chan struct{})
	go func() {
		_ = l.waitForHooks() // without it the refusal that is under way may go unread
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(demandWait):
	}
}

// writeLSM puts the tables of a policy set in force. A hook works with one set of tables
// throughout, the one in force when it started, so an operation is judged by the policies
// from before the change or by those from after it.
func (tm *TraceManager) writeLSM(t lsmTables) {
	l := tm.lsm.Load()
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	tm.writeLSMLocked(l, t)
}

// writeLSMLocked is writeLSM with l.mu held. It never waits: tables that need a set some
// hook may still read stay in l.next until freeSet has waited for that, and the newest
// ones win. So do those of a write that failed, which is tried again until it works. The
// gate, on when policies or kill chains need it, changes at once.
func (tm *TraceManager) writeLSMLocked(l *lsmMaps, t lsmTables) {
	if l.links == nil {
		return // stopped
	}
	ctl := l.written
	ctl.AgentPID, ctl.Enabled = agentPID(), 0
	if t.Enabled || tm.correlationKills.Load() {
		ctl.Enabled = 1
	}
	l.next = nil
	switch other := ctl.Set ^ 1; {
	case l.last != nil && lsmTablesEqual(*l.last, t):
	case len(t.Policies) == 0 && l.last != nil: // the first write shows that the maps take one
		ctl.Masks[ctl.Set].HookMask = [lsmHooks]uint64{} // nothing to look up
	case l.busy != nil:
		l.next = &t
	default:
		if err := l.writeSet(other, t); err != nil {
			ctl.Masks[ctl.Set].HookMask = [lsmHooks]uint64{}
			l.last, l.policies = nil, nil
			then := "no Kill policy denies until the tables are written"
			if ctlErr := l.writeCtl(ctl); ctlErr != nil {
				err, then = errors.Join(err, ctlErr), "what was in force stays so"
			}
			tm.retryLSMLocked(l, t, err, then)
			return
		}
		// The masks before the switch: a hook can read a control that is half written.
		ctl.Masks[other] = t.Ctl
		if err := l.writeCtl(ctl); err != nil {
			tm.retryLSMLocked(l, t, err, "what was in force stays so")
			return
		}
		ctl.Set = other
	}
	was := l.written.Set
	if err := l.writeCtl(ctl); err != nil {
		tm.retryLSMLocked(l, t, err, "what was in force stays so")
		return
	}
	if l.next != nil {
		return // they wait for the other set
	}
	l.failed, l.wrote = false, true
	if ctl.Set != was {
		l.busy = make(chan struct{})
		go tm.freeSet(l)
	}
	l.last = &t
	var attached uint64
	for _, name := range l.attached {
		attached |= 1 << lsmProgramHook[name]
	}
	var active []uint32
	for slot, id := range t.Policies {
		for h := 0; h < lsmHooks; h++ {
			if attached&(1<<h) != 0 && t.Ctl.HookMask[h]&(1<<slot) != 0 {
				active = append(active, id)
				break
			}
		}
	}
	if !slices.Equal(l.policies, active) {
		tm.log.Printf("BPF-LSM: %d Kill policies deny in the kernel: %v", len(active), active)
	}
	l.policies = active
}

// retryLSMLocked keeps t to be written again in lsmRetry, and logs the first failure of a
// row. then is what holds meanwhile. An object that never had its tables is not kept for
// another try (dropUnwrittenLSM). Called with l.mu held.
func (tm *TraceManager) retryLSMLocked(l *lsmMaps, t lsmTables, err error, then string) {
	switch {
	case l.failed:
	case !l.wrote:
		tm.log.Printf("BPF-LSM: %v", err)
	default:
		tm.log.Printf("BPF-LSM: %v: %s; trying again every %v", err, then, lsmRetry)
	}
	l.failed, l.next = true, &t
	if l.retry != nil {
		l.retry.Stop()
	}
	l.retry = time.AfterFunc(lsmRetry, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.failed && l.next != nil {
			tm.writeLSMLocked(l, *l.next)
		}
	})
}

// writeCtl writes the control where it changed. Called with l.mu held.
func (l *lsmMaps) writeCtl(ctl lsmCtl) error {
	if ctl == l.written {
		return nil
	}
	if err := l.ctl.Update(uint32(0), ctl, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("write control: %w", err)
	}
	l.written = ctl
	return nil
}

// freeSet waits, with every lock free, until no hook reads the set that was in force
// before, and puts the tables in force that came meanwhile.
func (tm *TraceManager) freeSet(l *lsmMaps) {
	for logged := false; ; logged = true {
		err := l.waitForHooks()
		l.mu.Lock()
		l.stuck = err != nil
		if err == nil || l.links == nil {
			break
		}
		l.mu.Unlock()
		if !logged {
			tm.log.Printf("BPF-LSM: %v: the next policy change denies later", err)
		}
		time.Sleep(time.Second)
	}
	defer l.mu.Unlock()
	close(l.busy)
	l.busy = nil
	if l.next != nil {
		tm.writeLSMLocked(l, *l.next)
	}
}

func lsmTablesEqual(a, b lsmTables) bool {
	return a.Enabled == b.Enabled && a.Ctl == b.Ctl && a.Slots == b.Slots &&
		maps.Equal(a.Names, b.Names) && maps.Equal(a.Paths, b.Paths)
}

// writeSet replaces the slots, names and paths of a set. Called with l.mu held.
func (l *lsmMaps) writeSet(set uint32, t lsmTables) error {
	for i := range t.Slots {
		if err := l.slots.Update(set*lsmSlots+u32FromInt(i), t.Slots[i], ebpf.UpdateAny); err != nil {
			return fmt.Errorf("write slot %d: %w", i, err)
		}
	}
	s := &l.sets[set]
	for k := range s.names0 {
		if _, keep := t.Names[k]; keep {
			continue
		}
		if err := s.names.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("remove name: %w", err)
		}
		delete(s.names0, k)
	}
	for k, mask := range t.Names {
		if err := s.names.Update(k, mask, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("write name: %w", err)
		}
		s.names0[k] = struct{}{}
	}
	for p := range s.paths0 {
		if _, keep := t.Paths[p]; keep {
			continue
		}
		if err := s.paths.Delete(lsmPathKeyOf(p)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("remove path: %w", err)
		}
		delete(s.paths0, p)
	}
	for p, mask := range t.Paths {
		if err := s.paths.Update(lsmPathKeyOf(p), mask, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("write path: %w", err)
		}
		s.paths0[p] = struct{}{}
	}
	return nil
}

// refreshLSMEnabled writes the gate after the correlation kill chains changed (under one
// hold of l.mu, so a policy write in between is not undone).
func (tm *TraceManager) refreshLSMEnabled() {
	l := tm.lsm.Load()
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if t := cmp.Or(l.next, l.last); t != nil {
		tm.writeLSMLocked(l, *t)
	}
}

// lsmArmEntry is one chain's arm of an entity: its hooks until expires
// (monotonic ns).
type lsmArmEntry struct {
	hooks   uint64
	public  bool
	expires uint64
	armedAt uint64 // monotonic ns of the first write of this arm
}

// lsmArmSweepAt: above this many armed entities an arm write first drops the
// expired ones (the kernel maps are LRU and bounded on their own).
const lsmArmSweepAt = 4096

// lsmArmMax bounds the armed entities the agent remembers to what the two
// kernel maps hold (4096 by task, 1024 by cgroup).
const lsmArmMax = 4096 + 1024

// armLSM arms the last step of chain ruleID for a.Key. Without the LSM
// object it does nothing: the chain still kills when it completes.
// runs (nil: no check) is asked under l.mu, as in disarmLSM and releaseLSMArm:
// clearLSMArms publishes a change of the chains under that lock.
func (tm *TraceManager) armLSM(a lsmArmSpec, ruleID string, runs func() bool) error {
	l := tm.lsm.Load()
	if l == nil {
		return nil
	}
	now, err := monotonicNow()
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.links == nil {
		return nil // stopped
	}
	if runs != nil && !runs() {
		return errors.New("the chain changed meanwhile")
	}
	if l.arms == nil {
		l.arms = map[lsmArmKey]map[string]lsmArmEntry{}
	}
	if len(l.arms) > lsmArmSweepAt {
		for key, m := range l.arms {
			for id, e := range m {
				if e.expires <= now {
					delete(m, id)
				}
			}
			if len(m) == 0 {
				delete(l.arms, key)
			}
		}
	}
	m := l.arms[a.Key]
	if m == nil && len(l.arms) >= lsmArmMax {
		if err := l.dropSoonestArmLocked(); err != nil {
			return err
		}
	}
	if m == nil {
		// The kernel holds one entry for a PID: an earlier process with it is gone.
		maps.DeleteFunc(l.arms, func(k lsmArmKey, _ map[string]lsmArmEntry) bool {
			return k.TGID != 0 && k.TGID == a.Key.TGID && k.StartTicks != a.Key.StartTicks
		})
		m = map[string]lsmArmEntry{}
		l.arms[a.Key] = m
	}
	old, again := m[ruleID]
	again = again && old.expires > now // the same arm again: in the kernel since old.armedAt
	m[ruleID] = lsmArmEntry{hooks: a.Hooks, public: a.Public, expires: now + u64FromInt64(a.Within.Nanoseconds()), armedAt: old.armedAt}
	if err := l.writeArmLocked(a.Key, now); err != nil {
		return err
	}
	if !again {
		// In the kernel from here on, not from before the map write.
		at, err := monotonicNow()
		if err != nil {
			return err
		}
		e := m[ruleID]
		e.armedAt = at
		m[ruleID] = e
	}
	return nil
}

// disarmLSM takes chain ruleID's arm of key away.
func (tm *TraceManager) disarmLSM(key lsmArmKey, ruleID string, runs func() bool) error {
	l := tm.lsm.Load()
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.links == nil || runs != nil && !runs() {
		return nil
	}
	if _, ok := l.arms[key][ruleID]; !ok {
		return nil
	}
	delete(l.arms[key], ruleID)
	now, err := monotonicNow()
	if err != nil {
		return err
	}
	return l.writeArmLocked(key, now)
}

// lsmArmCompletionGrace is how long the arm of a completed chain still
// denies. The step that completes a chain is traced at syscall entry, so the
// agent can read it and disarm before that same syscall reaches its LSM hook
// (seen on a 6.8 VM: the disarm 110 µs after execve entry, bprm_check at
// 134 µs, and the exec ran). A path lookup on a cold disk takes longer still.
const lsmArmCompletionGrace = time.Second

// releaseLSMArm ends chain ruleID's arm of key after evt completed the chain:
// it denies for lsmArmCompletionGrace more (an earlier expiry stays), so the
// completing step is still denied when its syscall reaches the hook. denied
// reports that the arm was in the kernel, live and covering evt's hook, with
// that hook's program attached, before evt entered its syscall: the kernel
// refused that step.
func (tm *TraceManager) releaseLSMArm(evt *TraceEvent, key lsmArmKey, ruleID string, runs func() bool) (denied bool, err error) {
	l := tm.lsm.Load()
	if l == nil {
		return false, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.links == nil || runs != nil && !runs() {
		return false, nil
	}
	e, ok := l.arms[key][ruleID]
	if !ok {
		return false, nil
	}
	if h, ok := lsmEventHooks[evt.EventName]; ok && e.hooks&(1<<h.hook) != 0 &&
		e.armedAt < evt.MonotonicNs && evt.MonotonicNs < e.expires && l.armedLocked(key, 1<<h.hook, evt.MonotonicNs) {
		for _, name := range l.attached {
			if lsmProgramHook[name] == h.hook {
				denied = true
			}
		}
	}
	now, err := monotonicNow()
	if err != nil {
		return denied, err
	}
	e.expires = min(e.expires, now+u64FromInt64(lsmArmCompletionGrace.Nanoseconds()))
	l.arms[key][ruleID] = e
	return denied, l.writeArmLocked(key, now)
}

// armedLocked reports whether the kernel still holds key's arm for the hook bit
// at time at: the LRU arm maps drop entries on their own when full.
func (l *lsmMaps) armedLocked(key lsmArmKey, hook, at uint64) bool {
	var v lsmArm
	var err error
	if key.Cgroup != 0 {
		err = l.armCgroup.Lookup(key.Cgroup, &v)
	} else {
		err = l.armTask.Lookup(key.TGID, &v)
	}
	return err == nil && v.StartTicks == key.StartTicks && v.Hooks&hook != 0 && v.ExpiresNs > at
}

// dropSoonestArmLocked forgets the armed entity whose arms run out first.
func (l *lsmMaps) dropSoonestArmLocked() error {
	var soonest lsmArmKey
	first := uint64(math.MaxUint64)
	for key, m := range l.arms {
		var last uint64
		for _, e := range m {
			last = max(last, e.expires)
		}
		if last < first {
			soonest, first = key, last
		}
	}
	delete(l.arms, soonest)
	return l.deleteArmLocked(soonest)
}

// clearLSMArms publishes a change of the kill chains and takes away the arms of
// the chains not in keep (those changed or removed), under one hold of l.mu: an
// event arms the version that goes and loses that arm here, or arms the new one
// after.
func (tm *TraceManager) clearLSMArms(keep map[string]bool, publish func()) {
	for {
		l := tm.lsm.Load()
		l.clearArms(keep, publish)
		if tm.lsm.Load() == l {
			return
		}
		// Another object was attached meanwhile, maybe with an arm of the version that goes.
	}
}

func (l *lsmMaps) clearArms(keep map[string]bool, publish func()) {
	if l == nil {
		publish()
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	publish()
	if l.links == nil {
		return
	}
	if len(keep) > 0 {
		now, err := monotonicNow()
		if err == nil {
			for key, m := range l.arms {
				n := len(m)
				maps.DeleteFunc(m, func(id string, _ lsmArmEntry) bool { return !keep[id] })
				if len(m) < n {
					if err := l.writeArmLocked(key, now); err != nil {
						log.Printf("BPF-LSM: remove an arm: %v", err)
					}
				}
			}
			return
		}
		log.Printf("BPF-LSM: read the clock, so every arm goes: %v", err)
	}
	for key := range l.arms {
		if err := l.deleteArmLocked(key); err != nil {
			log.Printf("BPF-LSM: remove an arm: %v", err)
		}
	}
	l.arms = nil
	if err := l.armUntil.Update(uint32(0), uint64(0), ebpf.UpdateAny); err != nil {
		log.Printf("BPF-LSM: reset the arm deadline: %v", err)
	}
	l.armEnd = 0
}

// writeArmLocked writes the union of the live arms of key, or removes the
// kernel entry when none is left. LSM_ARM_PUBLIC stays only when every arm
// that covers connect or send covers only public addresses.
func (l *lsmMaps) writeArmLocked(key lsmArmKey, now uint64) error {
	v := lsmArm{StartTicks: key.StartTicks}
	public, network := true, false
	first := uint64(math.MaxUint64)
	for id, e := range l.arms[key] {
		if e.expires <= now {
			delete(l.arms[key], id)
			continue
		}
		v.Hooks |= e.hooks
		if e.hooks&(1<<lsmHookConnect|1<<lsmHookSend) != 0 {
			network = true
			public = public && e.public
		}
		first = min(first, e.expires)
		v.ExpiresNs = max(v.ExpiresNs, e.expires)
	}
	if v.Hooks == 0 {
		delete(l.arms, key)
		return l.deleteArmLocked(key)
	}
	if network && public {
		v.Flags = lsmArmPublic
	}
	var err error
	if key.Cgroup != 0 {
		err = l.armCgroup.Update(key.Cgroup, v, ebpf.UpdateAny)
	} else {
		err = l.armTask.Update(key.TGID, v, ebpf.UpdateAny)
	}
	if err != nil {
		return err
	}
	if first < v.ExpiresNs {
		l.trimAtLocked(first, now)
	}
	if v.ExpiresNs > l.armEnd {
		if err := l.armUntil.Update(uint32(0), v.ExpiresNs, ebpf.UpdateAny); err != nil {
			return err
		}
		l.armEnd = v.ExpiresNs
	}
	return nil
}

// lsmArmTrimDelay is how long after its end an arm is taken out of a kernel
// entry that other arms keep, so that a step from the end of its window is
// still read against it.
const lsmArmTrimDelay = 100 * time.Millisecond

// trimAtLocked has trimArms run after the arm expiry at, unless it runs sooner.
func (l *lsmMaps) trimAtLocked(at, now uint64) {
	if l.trimAt != 0 && l.trimAt <= at {
		return
	}
	l.trimAt = at
	wait := time.Duration(i64FromU64(at-now)) + lsmArmTrimDelay
	if l.trim == nil {
		l.trim = time.AfterFunc(wait, l.trimArms)
		return
	}
	l.trim.Reset(wait)
}

// trimArms takes the hooks of ended arms out of the kernel entries, which hold
// the union of the arms of an entity until the last of them ends.
func (l *lsmMaps) trimArms() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.trimAt = 0
	if l.links == nil {
		return
	}
	now, err := monotonicNow()
	if err != nil {
		log.Printf("BPF-LSM: trim the arms: %v", err)
		return
	}
	next := uint64(math.MaxUint64)
	for key, m := range l.arms {
		first, last, ended := uint64(math.MaxUint64), uint64(0), false
		for _, e := range m {
			if e.expires <= now {
				ended = true
				continue
			}
			first, last = min(first, e.expires), max(last, e.expires)
		}
		switch {
		case ended:
			if err := l.writeArmLocked(key, now); err != nil {
				log.Printf("BPF-LSM: trim an arm: %v", err)
			}
		case first < last:
			next = min(next, first)
		}
	}
	if next != math.MaxUint64 {
		l.trimAtLocked(next, now)
	}
}

func (l *lsmMaps) deleteArmLocked(key lsmArmKey) error {
	var err error
	if key.Cgroup != 0 {
		err = l.armCgroup.Delete(key.Cgroup)
	} else {
		err = l.armTask.Delete(key.TGID)
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// lsmStatUnsure is LSM_STAT_UNSURE, an index of wafio_lsm_stats.
const lsmStatUnsure uint32 = 3

// lsmFailed reports whether the newest tables are not in force for a failure: of a write,
// or of the wait that has to end before they are written.
func (tm *TraceManager) lsmFailed() bool {
	l := tm.lsm.Load()
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.failed || l.stuck && l.next != nil
}

// lsmStatus is the LSM part of the trace status: the Kill policies that deny,
// operations they denied, and operations denied for a pending SIGKILL (a kernel
// rule's, or any other sender's: the process was dying anyway).
func (tm *TraceManager) lsmStatus() (policies []uint32, denied, deniedKilled, deniedArmed uint64) {
	l := tm.lsm.Load()
	if l == nil {
		return nil, 0, 0, 0
	}
	l.mu.Lock()
	policies = slices.Clone(l.policies)
	l.mu.Unlock()
	return policies, sumPerCPU(l.stats, 0), sumPerCPU(l.stats, 1), sumPerCPU(l.stats, 2)
}
