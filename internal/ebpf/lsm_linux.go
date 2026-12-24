//go:build linux

package ebpf

import (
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

const (
	lsmMapCtl   = "wafio_lsm_ctl"
	lsmMapSlots = "wafio_lsm_slots"
	lsmMapNames = "wafio_lsm_names"
	lsmMapPaths = "wafio_lsm_paths"
	lsmMapStats = "wafio_lsm_stats"

	lsmMapArmTask   = "wafio_lsm_arm_task"
	lsmMapArmCgroup = "wafio_lsm_arm_cgroup"
	lsmMapArmUntil  = "wafio_lsm_arm_until"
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
	coll     *ebpf.Collection
	links    []link.Link
	attached []string // program names, in the order of links
	ctl      *ebpf.Map
	slots    *ebpf.Map
	names    *ebpf.Map
	paths    *ebpf.Map
	stats    *ebpf.Map
	// arms of correlation chains: by tgid, by cgroup, and the latest expiry.
	armTask, armCgroup, armUntil lsmArmMap

	mu          sync.Mutex // one writer at a time; guards the fields below
	armEnd      uint64     // the latest arm expiry written to armUntil
	arms        map[lsmArmKey]map[string]lsmArmEntry
	lastEnabled bool // the gate as last written with last
	names0      map[[lsmNameLen]byte]struct{}
	paths0      map[string]struct{}
	last        *lsmTables // last written, nil before the first write
	policies    []uint32   // Kill policies with a hook whose program is attached

	trim   *time.Timer // runs trimArms
	trimAt uint64      // the arm expiry it is set for, 0 when it is not set
}

// lsmArmMap is the part of an arm map the agent uses.
type lsmArmMap interface {
	Update(key, value any, flags ebpf.MapUpdateFlags) error
	Delete(key any) error
	Lookup(key, valueOut any) error
}

// lsmQuiesce is how long writeLSM waits between switching policy matching off
// and rewriting the tables, so a hook that read the old control has finished.
// shortcut: a hook preempted for longer can pair the old control with new
// tables; add a generation number to the control and slots if that is seen.
const lsmQuiesce = 20 * time.Millisecond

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

// startLSM looks at the kernel once and attaches wafio_lsm.o where Kill blocking is
// wanted. Called by Start with tm.mu held, before the kill routes are first written.
func (tm *TraceManager) startLSM() {
	tm.lsmPlan = planKernelLSM(kernelLSMListPath, kernelSymbolsPath)
	if !tm.cfg.KillBlockingWanted(tm.killBlocking) {
		tm.lsmState = tm.lsmPlan.idle()
		return
	}
	tm.attachLSM()
}

// attachLSM loads and attaches wafio_lsm.o when the kernel runs BPF-LSM. Its tables are
// empty, so nothing is refused until they are written. A failure is logged and reported
// in the status, never returned: Kill then only kills. Called with tm.mu held.
func (tm *TraceManager) attachLSM() {
	plan := tm.lsmPlan
	if plan.Note != "" {
		tm.log.Print(plan.Note)
	}
	tm.lsmState = plan.State
	if !plan.Attach {
		return
	}
	path := filepath.Join(filepath.Dir(tm.cfg.ObjectPath), lsmObjectName)
	if _, err := os.Stat(path); err != nil {
		tm.lsmState = LSMStateMissing
		tm.log.Printf("BPF-LSM object %s not found (%v): Kill policies kill but do not deny the operation", path, err)
		return
	}
	l, err := loadLSMObject(path, tm.coll.Maps[traceMapProtected], tm.coll.Maps[traceMapConfig], tm.log.Printf)
	if err != nil {
		tm.lsmState = LSMStateFailed
		tm.log.Printf("BPF-LSM not attached: %v: Kill policies kill but do not deny the operation", err)
		return
	}
	tm.lsm.Store(l)
	tm.log.Printf("BPF-LSM attached (%s, state %s): Kill policies deny the operation before the kill", strings.Join(l.attached, ", "), plan.State)
}

// SetKillBlocking takes the control plane's choice whether Kill policies and kill chains
// also deny in the kernel (nil: nobody chose, so the host's own setting holds) and
// attaches or detaches wafio_lsm.o to match. The kills are the trace object's, which is
// not touched. What came of it is lsm_state.
func (tm *TraceManager) SetKillBlocking(choice *bool) {
	l, changed := tm.switchLSM(choice)
	if !changed {
		return
	}
	// With tm.mu free, since this takes the policy engine's lock: it writes the tables
	// from the policies in force, and until then nothing is refused. It also attaches the
	// probe for refused sends or takes it off.
	tm.policyEngine.SetKillCandidateRouting(tm.writeKillRoutes)
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.dropUnwrittenLSM(l)
}

// switchLSM attaches or detaches the object as choice and the host's setting want, and
// reports whether it did. attached is an object whose tables are still to be written.
func (tm *TraceManager) switchLSM(choice *bool) (attached *lsmMaps, changed bool) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	was := tm.cfg.KillBlockingWanted(tm.killBlocking)
	tm.killBlocking = choice
	switch {
	case !tm.running:
	case !tm.cfg.KillBlockingWanted(choice):
		if changed = tm.closeLSM(); changed {
			tm.log.Print("BPF-LSM detached: Kill policies kill but do not deny the operation")
		}
		tm.lsmState = tm.lsmPlan.idle()
	// Every push that says "on" tries a failed load again; the host's own setting is
	// tried when it comes into force, as at start.
	case tm.lsm.Load() == nil && (choice != nil || !was):
		tm.attachLSM()
		attached = tm.lsm.Load()
		return attached, attached != nil
	}
	return nil, changed
}

// dropUnwrittenLSM detaches l when its tables were not written, so that no host is left
// with half of them. Called with tm.mu held for writing.
func (tm *TraceManager) dropUnwrittenLSM(l *lsmMaps) {
	if l == nil || tm.lsm.Load() != l {
		return
	}
	l.mu.Lock()
	written := l.last != nil
	l.mu.Unlock()
	if written {
		return
	}
	tm.closeLSM()
	tm.lsmState = LSMStateFailed
	tm.log.Print("BPF-LSM detached, its tables were not written: Kill policies kill but do not deny the operation")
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
	l := &lsmMaps{
		coll:      coll,
		ctl:       coll.Maps[lsmMapCtl],
		slots:     coll.Maps[lsmMapSlots],
		names:     coll.Maps[lsmMapNames],
		paths:     coll.Maps[lsmMapPaths],
		stats:     coll.Maps[lsmMapStats],
		armTask:   coll.Maps[lsmMapArmTask],
		armCgroup: coll.Maps[lsmMapArmCgroup],
		armUntil:  coll.Maps[lsmMapArmUntil],
		names0:    map[[lsmNameLen]byte]struct{}{},
		paths0:    map[string]struct{}{},
	}
	if l.ctl == nil || l.slots == nil || l.names == nil || l.paths == nil || l.stats == nil ||
		coll.Maps[lsmMapArmTask] == nil || coll.Maps[lsmMapArmCgroup] == nil || coll.Maps[lsmMapArmUntil] == nil {
		coll.Close()
		return nil, fmt.Errorf("%s lacks an LSM map", path)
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
		l.close()
		return nil, errors.New("no LSM program attached")
	}
	return l, nil
}

// close detaches the programs and frees the object. Detaching can wait for the kernel, so
// it runs without l.mu: a policy sync or a chain arm, both in the path of a kill, finds
// l.links nil and goes on.
func (l *lsmMaps) close() {
	l.mu.Lock()
	links := l.links
	l.links = nil
	if l.trim != nil {
		l.trim.Stop()
	}
	// Nothing is refused from here on, however long the detach takes. When the write
	// fails, the detach still ends it.
	_ = l.ctl.Update(uint32(0), lsmCtl{}, ebpf.UpdateAny)
	l.mu.Unlock()
	for _, lk := range links {
		_ = lk.Close() // detach; the kernel drops the link with its fd
	}
	l.coll.Close()
}

// closeLSM detaches the object, if one is attached. Called with tm.mu held for writing,
// which keeps Status away from the maps.
func (tm *TraceManager) closeLSM() bool {
	l := tm.lsm.Swap(nil)
	if l != nil {
		l.close()
	}
	return l != nil
}

// stopLSM detaches the LSM programs. Called by Stop with tm.mu held.
func (tm *TraceManager) stopLSM() {
	tm.lsmState = ""
	tm.closeLSM()
}

// writeLSM writes the tables of a policy set. Policy matching is off while the
// slots, names and paths change, so a slot never pairs with another policy's
// entries; pending-SIGKILL denial stays on. A failed write leaves matching off
// and is logged: Kill then only kills.
func (tm *TraceManager) writeLSM(t lsmTables) {
	l := tm.lsm.Load()
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	tm.writeLSMLocked(l, t)
}

// writeLSMLocked is writeLSM with l.mu held. l.last keeps t as compiled from
// the policies; the gate is on when they or the correlation kill chains need
// it.
func (tm *TraceManager) writeLSMLocked(l *lsmMaps, t lsmTables) {
	enabled := t.Enabled || tm.correlationKills.Load()
	if l.links == nil || (l.last != nil && lsmTablesEqual(*l.last, t) && l.lastEnabled == enabled) {
		return // stopped, or nothing changed
	}
	was := l.policies
	l.last = nil
	// Off: no slot applies and every slot would need every condition, so a
	// hook that reads half of this and half of another control only loses
	// candidates. Pending-SIGKILL denial stays on.
	off := lsmCtl{AgentPID: agentPID(), NeedName: ^uint64(0), NeedPath: ^uint64(0), NeedExtra: ^uint64(0)}
	if enabled {
		off.Enabled = 1
	}
	if err := l.ctl.Update(uint32(0), off, ebpf.UpdateAny); err != nil {
		tm.log.Printf("BPF-LSM: write control: %v", err)
		return // the tables last written stay in force, and so does l.policies
	}
	l.policies = nil // no policy denies from here to the last write
	time.Sleep(lsmQuiesce)
	if err := l.writeTables(t); err != nil {
		tm.log.Printf("BPF-LSM: %v: no Kill policy denies until the next policy change", err)
		return
	}
	ctl := t.Ctl
	ctl.Enabled, ctl.AgentPID = off.Enabled, off.AgentPID
	if err := l.ctl.Update(uint32(0), ctl, ebpf.UpdateAny); err != nil {
		tm.log.Printf("BPF-LSM: write control: %v", err)
		return
	}
	l.last, l.lastEnabled = &t, enabled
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
	if !slices.Equal(was, active) {
		tm.log.Printf("BPF-LSM: %d Kill policies deny in the kernel: %v", len(active), active)
	}
	l.policies = active
}

func lsmTablesEqual(a, b lsmTables) bool {
	return a.Enabled == b.Enabled && a.Ctl == b.Ctl && a.Slots == b.Slots &&
		maps.Equal(a.Names, b.Names) && maps.Equal(a.Paths, b.Paths)
}

// writeTables replaces slots, names and paths. Called with l.mu held.
func (l *lsmMaps) writeTables(t lsmTables) error {
	for i := range t.Slots {
		if err := l.slots.Update(u32FromInt(i), t.Slots[i], ebpf.UpdateAny); err != nil {
			return fmt.Errorf("write slot %d: %w", i, err)
		}
	}
	for k := range l.names0 {
		if _, keep := t.Names[k]; keep {
			continue
		}
		if err := l.names.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("remove name: %w", err)
		}
		delete(l.names0, k)
	}
	for k, mask := range t.Names {
		if err := l.names.Update(k, mask, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("write name: %w", err)
		}
		l.names0[k] = struct{}{}
	}
	for p := range l.paths0 {
		if _, keep := t.Paths[p]; keep {
			continue
		}
		if err := l.paths.Delete(lsmPathKeyOf(p)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("remove path: %w", err)
		}
		delete(l.paths0, p)
	}
	for p, mask := range t.Paths {
		if err := l.paths.Update(lsmPathKeyOf(p), mask, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("write path: %w", err)
		}
		l.paths0[p] = struct{}{}
	}
	return nil
}

// refreshLSMEnabled rewrites the control after the correlation kill chains
// changed, with the tables last written (under one hold of l.mu, so a policy
// write in between is not undone).
func (tm *TraceManager) refreshLSMEnabled() {
	l := tm.lsm.Load()
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last != nil {
		tm.writeLSMLocked(l, *l.last)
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
func (tm *TraceManager) armLSM(a lsmArmSpec, ruleID string) error {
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
func (tm *TraceManager) disarmLSM(key lsmArmKey, ruleID string) error {
	l := tm.lsm.Load()
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.links == nil {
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
func (tm *TraceManager) releaseLSMArm(evt *TraceEvent, key lsmArmKey, ruleID string) (denied bool, err error) {
	l := tm.lsm.Load()
	if l == nil {
		return false, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.links == nil {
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

// clearLSMArms takes every arm away (the kill chains changed).
func (tm *TraceManager) clearLSMArms() {
	l := tm.lsm.Load()
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.links == nil {
		return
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
