package ebpf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// fakeTables stands in for the maps of the LSM object and for the hooks that read them.
type fakeTables struct {
	mu     sync.Mutex
	maps   map[string]map[any]any
	frozen string // the map that takes no write
	hooks  map[chan struct{}]struct{}
}

type fakeTable struct {
	of   *fakeTables
	name string
}

func (f fakeTable) Update(key, value any, _ ebpf.MapUpdateFlags) error {
	f.of.mu.Lock()
	defer f.of.mu.Unlock()
	if f.of.frozen == f.name {
		return errors.New("frozen")
	}
	if f.of.maps[f.name] == nil {
		f.of.maps[f.name] = map[any]any{}
	}
	f.of.maps[f.name][key] = value
	return nil
}

func (f fakeTable) Delete(key any) error {
	f.of.mu.Lock()
	defer f.of.mu.Unlock()
	delete(f.of.maps[f.name], key)
	return nil
}

func (f fakeTable) Lookup(any, any) error { return ebpf.ErrKeyNotExist }

func (f *fakeTables) get(name string, key any) any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maps[name][key]
}

func (f *fakeTables) ctl() lsmCtl {
	ctl, _ := f.get(lsmMapCtl, uint32(0)).(lsmCtl)
	return ctl
}

func (f *fakeTables) freeze(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.frozen = name
}

// hook runs what a hook does; wait returns once those that run at the call have ended.
func (f *fakeTables) hook(run func()) {
	ended := make(chan struct{})
	f.mu.Lock()
	f.hooks[ended] = struct{}{}
	f.mu.Unlock()
	run()
	f.mu.Lock()
	delete(f.hooks, ended)
	f.mu.Unlock()
	close(ended)
}

func (f *fakeTables) wait() error {
	f.mu.Lock()
	var running []chan struct{}
	for ended := range f.hooks {
		running = append(running, ended)
	}
	f.mu.Unlock()
	for _, ended := range running {
		<-ended
	}
	return nil
}

func newFakeTables() (*fakeTables, *lsmMaps) {
	f := &fakeTables{maps: map[string]map[any]any{}, hooks: map[chan struct{}]struct{}{}}
	l := &lsmMaps{coll: &ebpf.Collection{}, links: []link.Link{}, attached: []string{"wafio_lsm_unlink"}, waitForHooks: f.wait,
		ctl: fakeTable{f, lsmMapCtl}, slots: fakeTable{f, lsmMapSlots}, armTask: fakeArmMap{}, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}}
	for set := range l.sets {
		l.sets[set] = newLSMSet(fakeTable{f, lsmMapNames[set]}, fakeTable{f, lsmMapPaths[set]})
	}
	return f, l
}

func quietManager(l *lsmMaps) *TraceManager {
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	tm.lsm.Store(l)
	return tm
}

// waitForFreeSet returns when the next change is put in force at once.
func waitForFreeSet(l *lsmMaps) {
	for {
		l.mu.Lock()
		busy := l.busy
		l.mu.Unlock()
		if busy == nil {
			return
		}
		<-busy
	}
}

// tablesOf is a set of version%3+1 policies in which every table names the version.
func tablesOf(version uint32) lsmTables {
	policies := map[uint32]*EnforcementPolicy{}
	for i := range version%3 + 1 {
		id := version*10 + i
		policies[id] = lsmKill(id, EnforcementPolicy{EventTypes: []string{"unlink"}, MatchUID: &version,
			MatchComm: fmt.Sprint("v", version), MatchFilename: fmt.Sprintf("/%d/", version)})
	}
	return compileLSMTables(policies)
}

// However the hooks and the changes fall, a hook finds the masks, slots, names and paths of
// one version, and the last version comes into force.
func TestLSMHooksReadOneVersion(t *testing.T) {
	f, l := newFakeTables()
	tm := quietManager(l)
	tm.writeLSM(tablesOf(1))
	done := make(chan struct{})
	var hooks sync.WaitGroup
	for n := range 8 {
		hooks.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
				}
				f.hook(func() {
					set := f.ctl().Set
					masks := f.ctl().Masks[set]
					pause := func() { time.Sleep(time.Duration((i*7+n)%5) * 50 * time.Microsecond) }
					pause()
					first, _ := f.get(lsmMapSlots, set*lsmSlots).(lsmSlot)
					want := tablesOf(first.UID)
					pause()
					name, _ := f.get(lsmMapNames[set], lsmName(fmt.Sprint("v", first.UID))).(uint64)
					pause()
					path, _ := f.get(lsmMapPaths[set], lsmPathKeyOf(fmt.Sprintf("/%d/", first.UID))).(uint64)
					last, _ := f.get(lsmMapSlots, set*lsmSlots+u32FromInt(len(want.Policies)-1)).(lsmSlot)
					all := want.Ctl.HookMask[lsmHookUnlink]
					if masks != want.Ctl || name != all || path != all || last.UID != first.UID {
						t.Errorf("version %d: masks %+v, name %b, path %b, last slot of version %d", first.UID, masks, name, path, last.UID)
					}
				})
			}
		})
	}
	const versions = 400
	for v := uint32(2); v <= versions; v++ {
		tm.writeLSM(tablesOf(v))
		if v%5 != 0 {
			time.Sleep(time.Duration(v%7) * 50 * time.Microsecond)
		}
	}
	if !tm.lsmSettled(time.After(time.Minute)) {
		t.Fatal("the last change never came into force")
	}
	close(done)
	hooks.Wait()
	if ids, _, _, _ := tm.lsmStatus(); !slices.Equal(ids, tablesOf(versions).Policies) {
		t.Errorf("in force at the end: %v", ids)
	}
}

// While a hook still reads the tables of before the last change, the newest tables wait for
// it, and nothing else does: neither the gate, nor the end of every policy, nor stop.
func TestLSMChangesDuringALongHook(t *testing.T) {
	f, l := newFakeTables()
	tm := quietManager(l)
	inForce := func(when string, enabled uint32, version uint32) {
		t.Helper()
		var want []uint32
		mask := uint64(0)
		if version != 0 {
			want, mask = tablesOf(version).Policies, tablesOf(version).Ctl.HookMask[lsmHookUnlink]
		}
		ids, _, _, _ := tm.lsmStatus()
		ctl := f.ctl()
		if got := ctl.Masks[ctl.Set].HookMask[lsmHookUnlink]; !slices.Equal(ids, want) || ctl.Enabled != enabled || got != mask {
			t.Errorf("%s: policies %v, gate %d, mask %b, want %v, %d, %b", when, ids, ctl.Enabled, got, want, enabled, mask)
		}
	}
	// hold runs a hook until release.
	hold := func() (release func()) {
		started, end, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			f.hook(func() { close(started); <-end })
			close(ended)
		}()
		<-started
		return func() { close(end); <-ended }
	}

	tm.writeLSM(tablesOf(1))
	waitForFreeSet(l)
	release := hold()
	tm.writeLSM(tablesOf(2))
	inForce("the first change", 1, 2)
	tm.writeLSM(tablesOf(3))
	tm.writeLSM(tablesOf(4))
	inForce("two more", 1, 2)
	if tm.lsmSettled(time.After(0)) {
		t.Error("settled with a change to come")
	}
	release()
	tm.lsmSettled(nil)
	inForce("after the hook", 1, 4)

	waitForFreeSet(l)
	release = hold()
	tm.writeLSM(tablesOf(5))
	tm.writeLSM(tablesOf(6))
	tm.writeLSM(tablesOf(5))
	if !tm.lsmSettled(time.After(0)) {
		t.Error("a change that was taken back is still to come")
	}
	tm.writeLSM(tablesOf(6))
	tm.writeLSM(compileLSMTables(nil))
	inForce("no policy left", 0, 0)
	tm.correlationKills.Store(true)
	tm.refreshLSMEnabled()
	inForce("chains alone", 1, 0)
	tm.writeLSM(tablesOf(7))
	tm.correlationKills.Store(false)
	tm.refreshLSMEnabled()
	inForce("no chain, a policy to come", 1, 0)
	release()
	tm.lsmSettled(nil)
	inForce("after the second hook", 1, 7)

	waitForFreeSet(l)
	release = hold()
	tm.writeLSM(tablesOf(8))
	tm.writeLSM(tablesOf(9))
	busy := l.busy
	l.stop()()
	stopped := f.ctl()
	if stopped.Enabled != 0 || stopped.Masks[stopped.Set] != tablesOf(8).Ctl {
		t.Errorf("after stop: %+v", stopped)
	}
	release()
	<-busy
	tm.writeLSM(tablesOf(10))
	if f.ctl() != stopped {
		t.Error("written after stop")
	}
}

// Tables that could not be written are not in force, nor are the ones from before: they can
// name what is allowed now. The next change is written again.
func TestLSMFailedTableWrite(t *testing.T) {
	f, l := newFakeTables()
	tm := quietManager(l)
	tm.writeLSM(tablesOf(1))
	for i, name := range []string{lsmMapSlots, lsmMapNames[0], lsmMapPaths[0], lsmMapCtl} {
		waitForFreeSet(l)
		if set := l.written.Set; set == 0 { // the set to write is 0 each time
			tm.writeLSM(tablesOf(50 + u32FromInt(i)))
			waitForFreeSet(l)
		}
		before, _, _, _ := tm.lsmStatus()
		f.freeze(name)
		tm.writeLSM(tablesOf(100 + u32FromInt(i)))
		f.freeze("")
		ids, _, _, _ := tm.lsmStatus()
		ctl := f.ctl()
		if mask := ctl.Masks[ctl.Set].HookMask[lsmHookUnlink]; name == lsmMapCtl && !slices.Equal(ids, before) || name != lsmMapCtl && (len(ids) != 0 || mask != 0 || ctl.Enabled != 1) {
			t.Errorf("%s: policies %v, gate %d, mask %b", name, ids, ctl.Enabled, mask)
		}
		tm.writeLSM(tablesOf(100 + u32FromInt(i)))
		if ids, _, _, _ := tm.lsmStatus(); !slices.Equal(ids, tablesOf(100+u32FromInt(i)).Policies) {
			t.Errorf("%s: the next write left %v", name, ids)
		}
	}
}

// A kernel that cannot say when the hooks have ended is asked again.
func TestLSMWaitThatFails(t *testing.T) {
	f, l := newFakeTables()
	tm, failed := quietManager(l), false
	l.waitForHooks = func() error {
		if !failed {
			failed = true
			return errors.New("no memory")
		}
		return f.wait()
	}
	tm.writeLSM(tablesOf(1))
	tm.writeLSM(tablesOf(2))
	if !tm.lsmSettled(time.After(time.Minute)) {
		t.Fatal("the change never came into force")
	}
	if ids, _, _, _ := tm.lsmStatus(); !slices.Equal(ids, tablesOf(2).Policies) {
		t.Errorf("in force: %v", ids)
	}
}

// A set that a hook may still read is not written while the wait for the hooks fails.
func TestLSMFailedWaitKeepsTheSet(t *testing.T) {
	f, l := newFakeTables()
	tm := quietManager(l)
	tm.writeLSM(tablesOf(1))
	waitForFreeSet(l)
	var fail atomic.Bool
	asked := make(chan struct{}, 9)
	fail.Store(true)
	l.waitForHooks = func() error {
		if fail.Load() {
			asked <- struct{}{}
			return errors.New("no memory")
		}
		return f.wait()
	}
	tm.writeLSM(tablesOf(2)) // the set of version 1 is left
	tm.lsmState = LSMStateActive
	if got := tm.Status().LSMState; got != LSMStateActive {
		t.Errorf("lsm_state %s with the newest tables in force", got)
	}
	tm.writeLSM(tablesOf(3))
	<-asked
	<-asked // the first failure is over
	if got := tm.Status().LSMState; got != LSMStateFailed {
		t.Errorf("lsm_state %s while the newest tables wait for a wait that fails", got)
	}
	ctl := f.ctl()
	if got, _ := f.get(lsmMapSlots, (ctl.Set^1)*lsmSlots).(lsmSlot); got.UID != 1 || ctl.Masks[ctl.Set] != tablesOf(2).Ctl {
		t.Errorf("after a failed wait: set %d in force, the other holds version %d", ctl.Set, got.UID)
	}
	fail.Store(false)
	if !tm.lsmSettled(time.After(time.Minute)) {
		t.Fatal("never settled")
	}
	if got := tm.Status().LSMState; got != LSMStateActive {
		t.Errorf("lsm_state %s once they are in force", got)
	}
}

// A first write that fails is not said to be tried again: the object is detached.
func TestLSMFailedFirstWrite(t *testing.T) {
	f, l := newFakeTables()
	tm := quietManager(l)
	var logs strings.Builder
	tm.log.SetOutput(&logs)
	f.freeze(lsmMapSlots)
	tm.writeLSM(tablesOf(1))
	tm.mu.Lock()
	tm.dropUnwrittenLSM(l)
	tm.mu.Unlock()
	if got := logs.String(); strings.Contains(got, "trying again") || !strings.Contains(got, "detached") {
		t.Errorf("log: %s", got)
	}
}

// A set holds the names and paths of its version and none from before.
func TestLSMNothingStaysInASet(t *testing.T) {
	f, l := newFakeTables()
	tm := quietManager(l)
	for v := uint32(1); v <= 5; v++ {
		tm.writeLSM(tablesOf(v))
		waitForFreeSet(l)
		set, want := f.ctl().Set, tablesOf(v)
		f.mu.Lock()
		if n, p := len(f.maps[lsmMapNames[set]]), len(f.maps[lsmMapPaths[set]]); n != len(want.Names) || p != len(want.Paths) {
			t.Errorf("version %d: %d names and %d paths, want %d and %d", v, n, p, len(want.Names), len(want.Paths))
		}
		f.mu.Unlock()
	}
}

// A write that failed is tried again until it works, with the newest tables, and the status
// says meanwhile that blocking failed. One line tells of it.
func TestLSMFailedWriteIsTriedAgain(t *testing.T) {
	was := lsmRetry
	lsmRetry = 5 * time.Millisecond
	t.Cleanup(func() { lsmRetry = was })
	for _, name := range []string{lsmMapSlots, lsmMapNames[1], lsmMapPaths[1], lsmMapCtl} {
		f, l := newFakeTables()
		tm := quietManager(l)
		var logs strings.Builder
		tm.log.SetOutput(&logs)
		tm.lsmState = LSMStateActive
		tm.writeLSM(tablesOf(1))
		waitForFreeSet(l)
		f.freeze(name)
		tm.writeLSM(tablesOf(2))
		time.Sleep(20 * lsmRetry)
		tm.writeLSM(tablesOf(3))
		time.Sleep(20 * lsmRetry)
		if got := tm.Status().LSMState; got != LSMStateFailed {
			t.Errorf("%s: lsm_state %s while the write fails", name, got)
		}
		if !tm.lsmSettled(time.After(0)) {
			t.Errorf("%s: a push waits for a write that fails", name)
		}
		l.mu.Lock()
		if n := strings.Count(logs.String(), "trying again"); n != 1 {
			t.Errorf("%s: %d lines: %s", name, n, logs.String())
		}
		l.mu.Unlock()
		f.freeze("")
		for end := time.Now().Add(time.Minute); tm.Status().LSMState != LSMStateActive; time.Sleep(lsmRetry) {
			if time.Now().After(end) {
				t.Fatalf("%s: never written", name)
			}
		}
		ids, _, _, _ := tm.lsmStatus()
		if ctl := f.ctl(); !slices.Equal(ids, tablesOf(3).Policies) || ctl.Masks[ctl.Set] != tablesOf(3).Ctl {
			t.Errorf("%s: in force %v", name, ids)
		}
		l.stop()()
	}
}

// A policy push does not wait for Start or Stop, which hold tm.mu for seconds.
func TestPolicyPushWhileTheTraceStartsOrStops(t *testing.T) {
	_, l := newFakeTables()
	tm := quietManager(l)
	tm.policyEngine.SetKillCandidateRouting(tm.writeKillRoutes)
	tm.mu.Lock()
	defer tm.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- tm.ReplacePolicies(nil) }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(demandWait + time.Second):
		t.Error("the push waits for tm.mu")
	}
}

// The end of a run waits for the hooks that run, whose refusals the trace still has to read,
// but not for ever.
func TestLSMStopWaitsForTheHooks(t *testing.T) {
	for _, ends := range []bool{true, false} {
		f, l := newFakeTables()
		hook, goOn := make(chan struct{}), make(chan struct{})
		go f.hook(func() { close(hook); <-goOn })
		<-hook
		if ends {
			time.AfterFunc(100*time.Millisecond, func() { close(goOn) })
		}
		begun := time.Now()
		quietManager(l).stopLSM()
		if took := time.Since(begun); ends && (took < 100*time.Millisecond || took >= demandWait) || !ends && (took < demandWait || took > 2*demandWait) {
			t.Errorf("a hook that ends %t: waited %s", ends, took)
		}
		if ctl := f.ctl(); ctl.Enabled != 0 {
			t.Error("the gate is still on")
		}
		if !ends {
			close(goOn)
		}
	}
}

// While the kernel takes its time to load the object or to detach it, the switch, a policy
// change, the status and the end of the run return, and the last wish wins.
func TestKillBlockingWhileTheKernelTakesItsTime(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, lsmObjectName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	was := loadLSMObject
	t.Cleanup(func() { loadLSMObject = was })
	loading, goOn := make(chan struct{}), make(chan struct{})
	loadLSMObject = func(string, *ebpf.Map, *ebpf.Map, func(string, ...any)) (*lsmMaps, error) {
		loading <- struct{}{}
		<-goOn
		_, l := newFakeTables()
		l.links = []link.Link{heldLink{closing: loading, goOn: goOn}}
		return l, nil
	}
	tm := NewTraceManager(TraceManagerConfig{ObjectPath: filepath.Join(dir, "wafio_trace.o")}, log.New(io.Discard, "", 0))
	start := func() {
		_, cancel := context.WithCancel(context.Background())
		tm.mu.Lock()
		defer tm.mu.Unlock()
		tm.coll, tm.running, tm.cancel = &ebpf.Collection{}, true, cancel
		tm.lsmPlan = lsmPlan{Attach: true, State: LSMStateActive}
		tm.lsmState = tm.lsmPlan.idle()
		tm.policyEngine.SetKillCandidateRouting(tm.writeKillRoutes)
	}
	on, off := true, false
	policy := lsmKill(1, EnforcementPolicy{Name: "p", EventTypes: []string{"unlink"}, MatchFilename: "/srv/files/"})
	quick := func(what string, step func()) {
		t.Helper()
		done, begun := make(chan struct{}), time.Now()
		go func() { step(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: never returned", what)
		}
		if took := time.Since(begun); took > demandWait+time.Second {
			t.Errorf("%s took %s", what, took)
		}
	}
	check := func(when, state string, ids ...uint32) {
		t.Helper()
		quick("status "+when, func() {
			if s := tm.Status(); s.LSMState != state || !slices.Equal(s.LSMPolicyIDs, ids) {
				t.Errorf("%s: lsm_state %q, lsm_policy_ids %v, want %q, %v", when, s.LSMState, s.LSMPolicyIDs, state, ids)
			}
		})
	}
	// The probe that reads the sends which the object refuses.
	refusedSends := func(when string, want bool) {
		t.Helper()
		for _, d := range tm.demand {
			if !d.probe.onDemand(killRoutes{Blocking: true}) || d.probe.onDemand(killRoutes{}) {
				continue
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			if d.needed != want {
				t.Errorf("%s: %s needed %t, want %t", when, d.probe.label(), d.needed, want)
			}
			return
		}
		t.Error("no probe for refused sends")
	}
	push := func() {
		if err := tm.ReplacePolicies([]EnforcementPolicy{*policy}); err != nil {
			t.Error(err)
		}
	}

	start()
	quick("on", func() { go func() { <-loading }(); tm.SetKillBlocking(&on) })
	check("during the load", LSMStateOff)
	quick("a policy during the load", push)
	quick("off during the load", func() { tm.SetKillBlocking(&off) })
	quick("on again during the load", func() { tm.SetKillBlocking(&on) })
	goOn <- struct{}{}
	tm.lsmSettled(nil)
	check("loaded", LSMStateActive, 1)

	quick("off", func() { go func() { <-loading }(); tm.SetKillBlocking(&off) })
	check("during the detach", LSMStateOff)
	refusedSends("during the detach", true)
	quick("a policy during the detach", push)
	quick("on during the detach", func() { tm.SetKillBlocking(&on) })
	check("on during the detach", LSMStateOff)
	goOn <- struct{}{} // detached
	<-loading
	refusedSends("detached", false)
	quick("off during the next load", func() { tm.SetKillBlocking(&off) })
	goOn <- struct{}{} // loaded, for nobody
	<-loading          // and detached
	quick("on during its detach", func() { tm.SetKillBlocking(&on) })
	goOn <- struct{}{}
	<-loading
	quick("stop during the load", func() { _ = tm.Stop() })
	check("stopped", "")
	start()
	quick("on in the next run", func() { tm.SetKillBlocking(&on) })
	goOn <- struct{}{} // loaded for the run that ended
	<-loading
	goOn <- struct{}{} // detached
	<-loading
	goOn <- struct{}{} // loaded for this one
	tm.lsmSettled(nil)
	check("in the next run", LSMStateActive, 1)
	quick("stop", func() { go func() { <-loading; goOn <- struct{}{} }(); _ = tm.Stop() })
	tm.lsmSettled(nil)
}

// heldLink says when it is being closed, and waits for the go-ahead.
type heldLink struct {
	link.Link
	closing chan<- struct{}
	goOn    <-chan struct{}
}

func (l heldLink) Close() error {
	l.closing <- struct{}{}
	<-l.goOn
	return nil
}
