package ebpf

import (
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// fakeArmMap holds arm map entries; the kernel's LRU may drop any of them.
type fakeArmMap map[any]any

func (f fakeArmMap) Update(key, value any, _ ebpf.MapUpdateFlags) error {
	f[key] = value
	return nil
}

func (f fakeArmMap) Delete(key any) error {
	delete(f, key)
	return nil
}

func (f fakeArmMap) Lookup(key, out any) error {
	v, ok := f[key].(lsmArm)
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	*out.(*lsmArm) = v
	return nil
}

func TestReleaseLSMArmReportsOnlyWhatTheKernelHeld(t *testing.T) {
	task := fakeArmMap{}
	l := &lsmMaps{links: []link.Link{}, attached: []string{"wafio_lsm_exec"}, armTask: task, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}}
	tm := &TraceManager{}
	tm.lsm.Store(l)
	release := func(tgid uint32, evict bool) bool {
		t.Helper()
		key := lsmArmKey{TGID: tgid, StartTicks: 7}
		if err := tm.armLSM(lsmArmSpec{Key: key, Hooks: 1 << lsmHookExec, Within: time.Minute}, "r", nil); err != nil {
			t.Fatal(err)
		}
		now, err := monotonicNow()
		if err != nil {
			t.Fatal(err)
		}
		if evict {
			delete(task, tgid)
		}
		denied, err := tm.releaseLSMArm(&TraceEvent{EventName: "execve", MonotonicNs: now}, key, "r", nil)
		if err != nil {
			t.Fatal(err)
		}
		return denied
	}
	if !release(1, false) {
		t.Error("an arm the kernel held was not reported")
	}
	if release(2, true) {
		t.Error("an arm the kernel had dropped was reported as a denial")
	}
}

// An edit of the kill chains takes the arms of the changed ones only.
func TestKillChainEditKeepsTheArmsOfOthers(t *testing.T) {
	task := fakeArmMap{}
	tm, load, _ := chainManager()
	tm.lsm.Store(&lsmMaps{links: []link.Link{}, armTask: task, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}})
	kept := killChain("kept", "openat", "execve")
	load(100, kept, killChain("other", "openat", "connect"))
	for tgid, a := range map[uint32]struct {
		hook int
		id   string
	}{1: {lsmHookExec, "kept"}, 2: {lsmHookConnect, "other"}} {
		if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: tgid, StartTicks: 1}, Hooks: 1 << a.hook, Within: time.Minute}, a.id, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: 1, StartTicks: 1}, Hooks: 1 << lsmHookOpen, Within: time.Minute}, "other", nil); err != nil {
		t.Fatal(err)
	}
	load(200, kept, killChain("other", "openat", "bind"))
	if v, ok := task[uint32(1)].(lsmArm); !ok || v.Hooks != 1<<lsmHookExec {
		t.Errorf("arm of the unchanged chain: %+v %v", v, ok)
	}
	if v, ok := task[uint32(2)]; ok {
		t.Errorf("arm of the changed chain stays: %+v", v)
	}
	load(300)
	if len(task) != 0 {
		t.Errorf("arms without kill chains: %+v", task)
	}
}

// An edit of the chain that armed an earlier process of a PID leaves the arm of
// the process that has the PID now.
func TestKillChainEditAfterPIDReuse(t *testing.T) {
	task := fakeArmMap{}
	tm, load, _ := chainManager()
	tm.lsm.Store(&lsmMaps{links: []link.Link{}, armTask: task, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}})
	kept := killChain("kept", "openat", "execve")
	load(100, kept, killChain("other", "openat", "connect"))
	arm := func(startTicks uint64, hook int, rule string) {
		t.Helper()
		if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: 7, StartTicks: startTicks}, Hooks: 1 << hook, Within: time.Minute}, rule, nil); err != nil {
			t.Fatal(err)
		}
	}
	arm(1, lsmHookConnect, "other")
	arm(2, lsmHookExec, "kept")
	load(200, kept, killChain("other", "openat", "bind"))
	if v, ok := task[uint32(7)].(lsmArm); !ok || v.StartTicks != 2 || v.Hooks != 1<<lsmHookExec {
		t.Errorf("arm of the live process after the edit: %+v %v", v, ok)
	}
}

// armedChains is chainManager with BPF-LSM arms in fake maps. read correlates
// an event of cgroup 42: a cgroup arm needs no process.
func armedChains() (tm *TraceManager, load func(uint64, ...*tracefilter.CorrelationRule), read func(uint64, string), cgroups fakeArmMap) {
	tm, load, _ = chainManager()
	cgroups = fakeArmMap{}
	tm.lsm.Store(&lsmMaps{links: []link.Link{}, armTask: fakeArmMap{}, armCgroup: cgroups, armUntil: fakeArmMap{}})
	read = func(at uint64, name string) {
		tm.correlate(&TraceEvent{EventName: name, PID: 4194303, CgroupID: 42, MonotonicNs: at, TimestampNs: int64(at)}, at)
	}
	return tm, load, read, cgroups
}

func cgroupChain(within time.Duration, names ...string) *tracefilter.CorrelationRule {
	r := killChain("c", names...)
	r.Entity, r.Stages[1].Within = tracefilter.CorrelateByCgroup, within
	return r
}

// A change of the kill chains can come while an event is being correlated: it
// arms only a chain that still runs.
func TestKillChainReplacedMidEventGetsNoArm(t *testing.T) {
	old := cgroupChain(time.Minute, "openat", "execve")
	changed := cgroupChain(30*time.Second, "openat", "execve")
	renamed := cgroupChain(time.Minute, "openat", "execve")
	renamed.Name = "renamed"
	type edit = []*tracefilter.CorrelationRule
	for _, c := range []struct {
		name  string
		edits []edit
		arms  uint64
	}{
		{"changed", []edit{{changed}}, 0},
		{"removed", []edit{nil}, 0},
		{"changed and changed back", []edit{{changed}, {old}}, 0},
		{"renamed", []edit{{renamed}}, 1},
		{"another added", []edit{{old, killChain("other", "bind", "listen")}}, 1},
	} {
		tm, load, read, cgroups := armedChains()
		load(100, old)
		// The classifier runs after correlate took the chains and before it arms.
		tm.SetCorrelationClassifier(func(evt *TraceEvent) (tracefilter.CorrelationEvent, bool, bool) {
			for i, rules := range c.edits {
				load(200+uint64(i), rules...)
			}
			return correlationEventOf(evt), false, true
		})
		read(150, "openat")
		if n := tm.correlationArmed.Load(); uint64(len(cgroups)) != c.arms || n != c.arms {
			t.Errorf("%s: %d arms in the kernel, %d counted, want %d", c.name, len(cgroups), n, c.arms)
		}
	}
}

// The other ring reader can arm the new version meanwhile: a step of the
// replaced one, a restart or a completion, leaves that arm as it is.
func TestStepOfAReplacedKillChainLeavesTheNewArm(t *testing.T) {
	for _, c := range []struct {
		name   string
		stages []string
		event  string
	}{
		{"restart", []string{"openat", "connect", "execve"}, "openat"},
		{"completion", []string{"openat", "execve"}, "execve"},
	} {
		tm, load, read, cgroups := armedChains()
		load(100, cgroupChain(time.Minute, c.stages...))
		read(110, "openat")
		var armed lsmArm
		tm.SetCorrelationClassifier(func(evt *TraceEvent) (tracefilter.CorrelationEvent, bool, bool) {
			tm.SetCorrelationClassifier(nil)
			load(200, cgroupChain(30*time.Second, c.stages...))
			for _, name := range c.stages[:len(c.stages)-1] {
				read(300, name)
			}
			armed, _ = cgroups[uint64(42)].(lsmArm)
			return correlationEventOf(evt), false, true
		})
		read(150, c.event)
		if armed.Hooks == 0 || cgroups[uint64(42)] != any(armed) {
			t.Errorf("%s: the new arm %+v is now %+v", c.name, armed, cgroups[uint64(42)])
		}
	}
}

// A chain is asked whether it still runs under the lock of the arms, so no
// change comes between the answer and the write.
func TestArmsAskForTheirChainUnderTheLock(t *testing.T) {
	l := &lsmMaps{links: []link.Link{}, armTask: fakeArmMap{}, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}}
	tm := &TraceManager{}
	tm.lsm.Store(l)
	asked := 0
	runs := func() bool {
		asked++
		if l.mu.TryLock() {
			l.mu.Unlock()
			t.Errorf("call %d: asked without the lock", asked)
		}
		return true
	}
	key := lsmArmKey{TGID: 1, StartTicks: 7}
	if err := tm.armLSM(lsmArmSpec{Key: key, Hooks: 1 << lsmHookExec, Within: time.Minute}, "r", runs); err != nil {
		t.Fatal(err)
	}
	if _, err := tm.releaseLSMArm(&TraceEvent{EventName: "execve"}, key, "r", runs); err != nil {
		t.Fatal(err)
	}
	if err := tm.disarmLSM(key, "r", runs); err != nil {
		t.Fatal(err)
	}
	if asked != 3 {
		t.Errorf("asked %d times, want by arm, release and disarm", asked)
	}
}

// A change publishes its chains under the lock of the arms. Published before
// it, an event could arm the new version and lose that arm with the old ones.
func TestKillChainsArePublishedUnderTheLockOfTheArms(t *testing.T) {
	l := &lsmMaps{links: []link.Link{}, armTask: fakeArmMap{}, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}}
	tm, load, _ := chainManager()
	tm.lsm.Store(l)
	load(100, killChain("c", "openat", "execve"))
	was := tm.correlation.Load()
	l.mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		load(200, killChain("c", "openat", "connect"))
	}()
	time.Sleep(50 * time.Millisecond) // nothing tells that the change waits for the lock
	if tm.correlation.Load() != was {
		t.Error("the change was published while the lock of the arms was held")
	}
	l.mu.Unlock()
	<-done
}

// deleteWatchArmMap tells when an arm is taken out of the kernel.
type deleteWatchArmMap struct {
	fakeArmMap
	deleted func()
}

func (m deleteWatchArmMap) Delete(key any) error {
	m.deleted()
	return m.fakeArmMap.Delete(key)
}

// A change publishes its chains before it takes their arms away. The other way
// round, an event could arm the old version in between, and that arm would stay.
func TestKillChainsArePublishedBeforeTheirArmsGo(t *testing.T) {
	old, changed := killChain("c", "openat", "execve"), killChain("c", "openat", "connect")
	tm, load, _ := chainManager()
	var atDelete *tracefilter.CorrelationRule // the chain in force when the arm went
	task := deleteWatchArmMap{fakeArmMap{}, func() {
		sets := *tm.correlation.Load()
		atDelete = sets[len(sets)-1].chains[0].rule
	}}
	tm.lsm.Store(&lsmMaps{links: []link.Link{}, armTask: task, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}})
	load(100, old)
	if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: 1, StartTicks: 1}, Hooks: 1 << lsmHookExec, Within: time.Minute}, "c", nil); err != nil {
		t.Fatal(err)
	}
	load(200, changed)
	if atDelete != changed {
		t.Errorf("the arm went while %+v was in force, want the new chains", atDelete)
	}
}

// Kill blocking can come on while the chains change: an arm of the version that goes does
// not stay in the object attached meanwhile.
func TestKillChainsThatChangeWhileAnObjectIsAttached(t *testing.T) {
	_, l := newFakeTables()
	tm, attached := quietManager(nil), false
	tm.clearLSMArms(nil, func() {
		if attached {
			return
		}
		attached = true
		tm.lsm.Store(l)
		if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: 1, StartTicks: 1}, Hooks: 1 << lsmHookExec, Within: time.Minute}, "c", nil); err != nil {
			t.Fatal(err)
		}
	})
	if len(l.arms) != 0 {
		t.Errorf("arms of the old version: %v", l.arms)
	}
}

// The window of an arm runs from the event on the kernel's clock. Wall times of
// events keep the offset of the agent's start, so a later step of the wall
// clock must not count.
func TestKillChainArmWindowIgnoresTheWallClock(t *testing.T) {
	for _, step := range []time.Duration{0, -time.Hour, time.Hour} {
		tm, load, _, cgroups := armedChains()
		chain := cgroupChain(time.Minute, "openat", "execve")
		load(100, chain)
		load(100+uint64(20*time.Second), chain) // the same chains: only the clock moves
		before, err := monotonicNow()
		if err != nil {
			t.Fatal(err)
		}
		tm.correlate(&TraceEvent{EventName: "openat", PID: 4194303, CgroupID: 42, MonotonicNs: 100, TimestampNs: time.Now().Add(-step).UnixNano()}, 100)
		v, ok := cgroups[uint64(42)].(lsmArm)
		if !ok {
			t.Errorf("clock stepped by %v: no arm", step)
			continue
		}
		if left := time.Duration(v.ExpiresNs - before); left < 39*time.Second || left > 41*time.Second {
			t.Errorf("clock stepped by %v: the arm lasts %v, want 40s", step, left)
		}
	}
}

func TestLSMArmsAreBounded(t *testing.T) {
	task := fakeArmMap{}
	l := &lsmMaps{links: []link.Link{}, armTask: task, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}}
	tm := &TraceManager{}
	tm.lsm.Store(l)
	for i := range uint32(lsmArmMax + 20) {
		within := time.Hour + time.Duration(i)*time.Second
		if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: i + 1, StartTicks: 1}, Hooks: 1, Within: within}, "r", nil); err != nil {
			t.Fatal(err)
		}
	}
	if len(l.arms) != lsmArmMax || len(task) != lsmArmMax {
		t.Fatalf("remembered %d arms, map holds %d, want %d", len(l.arms), len(task), lsmArmMax)
	}
	if _, ok := task[uint32(1)]; ok {
		t.Error("the arm that ran out first was kept")
	}
}

// Above lsmArmSweepAt an arm write drops the arms that have ended, and no other.
func TestLSMArmSweepKeepsOpenWindows(t *testing.T) {
	l := &lsmMaps{links: []link.Link{}, armTask: fakeArmMap{}, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}}
	tm := &TraceManager{}
	tm.lsm.Store(l)
	arm := func(tgid uint32, within time.Duration) {
		t.Helper()
		if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: tgid, StartTicks: 1}, Hooks: 1, Within: within}, "r", nil); err != nil {
			t.Fatal(err)
		}
	}
	const soon = lsmArmSweepAt + 2
	for tgid := range uint32(lsmArmSweepAt + 1) {
		arm(tgid+1, time.Hour)
	}
	start := time.Now()
	arm(soon, 100*time.Millisecond)
	arm(soon+1, time.Hour) // sweeps
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, kept := l.arms[lsmArmKey{TGID: soon, StartTicks: 1}]; !kept && time.Since(start) < 100*time.Millisecond {
		t.Error("an arm whose window was open was dropped")
	}
}

// The kernel entry of an entity holds the hooks of all its arms. Those of an
// arm that has ended leave it while a longer arm keeps the entry.
func TestLSMArmLosesTheHooksOfAnEndedArm(t *testing.T) {
	task := fakeArmMap{}
	l := &lsmMaps{links: []link.Link{}, armTask: task, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}}
	tm := &TraceManager{}
	tm.lsm.Store(l)
	key := lsmArmKey{TGID: 1, StartTicks: 7}
	arm := func(rule string, hook int, within time.Duration) {
		t.Helper()
		if err := tm.armLSM(lsmArmSpec{Key: key, Hooks: 1 << hook, Within: within}, rule, nil); err != nil {
			t.Fatal(err)
		}
	}
	hooks := func() uint64 {
		l.mu.Lock()
		defer l.mu.Unlock()
		v, _ := task[uint32(1)].(lsmArm)
		return v.Hooks
	}
	arm("long", lsmHookOpen, time.Minute)
	arm("short", lsmHookExec, 200*time.Millisecond)
	arm("middle", lsmHookConnect, time.Second)
	if got := hooks(); got != 1<<lsmHookOpen|1<<lsmHookExec|1<<lsmHookConnect {
		t.Fatalf("hooks %#x with three live arms", got)
	}
	for _, want := range []uint64{1<<lsmHookOpen | 1<<lsmHookConnect, 1 << lsmHookOpen} {
		for deadline := time.Now().Add(3 * time.Second); hooks() != want; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("hooks %#x, want %#x", hooks(), want)
			}
		}
	}
}

// No arm leaves the kernel entry before its window ends, also when the entry is
// rewritten just before that, or the chain arms again.
func TestLSMArmKeepsItsHooksToTheEndOfItsWindow(t *testing.T) {
	task, until := fakeArmMap{}, fakeArmMap{}
	l := &lsmMaps{links: []link.Link{}, armTask: task, armCgroup: fakeArmMap{}, armUntil: until}
	tm := &TraceManager{}
	tm.lsm.Store(l)
	mono := func() uint64 {
		t.Helper()
		now, err := monotonicNow()
		if err != nil {
			t.Fatal(err)
		}
		return now
	}
	ends := map[int]uint64{} // hook: when its window ends, at the earliest
	arm := func(rule string, hook int, within time.Duration) {
		t.Helper()
		ends[hook] = mono() + u64FromInt64(within.Nanoseconds())
		if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: 1, StartTicks: 7}, Hooks: 1 << hook, Within: within}, rule, nil); err != nil {
			t.Fatal(err)
		}
	}
	held := func() {
		t.Helper()
		l.mu.Lock()
		v, _ := task[uint32(1)].(lsmArm)
		armed, _ := until[uint32(0)].(uint64)
		l.mu.Unlock()
		at := mono() // a window that is open now was open when the maps were read
		for hook, end := range ends {
			if at < end && (v.Hooks&(1<<hook) == 0 || v.ExpiresNs < end || armed < end) {
				t.Fatalf("hook %d, %d ns before its window ends: entry %+v, armed until %d", hook, end-at, v, armed)
			}
		}
	}
	arm("long", lsmHookOpen, time.Minute)
	arm("short", lsmHookExec, 300*time.Millisecond)
	start := time.Now()
	for step := 0; time.Since(start) < 700*time.Millisecond; time.Sleep(time.Millisecond) {
		held()
		switch since := time.Since(start); {
		case step == 0 && since > 200*time.Millisecond:
			arm("short", lsmHookExec, 200*time.Millisecond) // the same chain again
			step++
		case step == 1 && since > 370*time.Millisecond:
			arm("late", lsmHookConnect, time.Second) // rewrites the entry shortly before exec ends
			step++
		}
	}
}
