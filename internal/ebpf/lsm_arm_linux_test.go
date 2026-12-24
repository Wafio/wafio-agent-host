package ebpf

import (
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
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
		if err := tm.armLSM(lsmArmSpec{Key: key, Hooks: 1 << lsmHookExec, Within: time.Minute}, "r"); err != nil {
			t.Fatal(err)
		}
		now, err := monotonicNow()
		if err != nil {
			t.Fatal(err)
		}
		if evict {
			delete(task, tgid)
		}
		denied, err := tm.releaseLSMArm(&TraceEvent{EventName: "execve", MonotonicNs: now}, key, "r")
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

func TestLSMArmsAreBounded(t *testing.T) {
	task := fakeArmMap{}
	l := &lsmMaps{links: []link.Link{}, armTask: task, armCgroup: fakeArmMap{}, armUntil: fakeArmMap{}}
	tm := &TraceManager{}
	tm.lsm.Store(l)
	for i := range uint32(lsmArmMax + 20) {
		within := time.Hour + time.Duration(i)*time.Second
		if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: i + 1, StartTicks: 1}, Hooks: 1, Within: within}, "r"); err != nil {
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
		if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: tgid, StartTicks: 1}, Hooks: 1, Within: within}, "r"); err != nil {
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
		if err := tm.armLSM(lsmArmSpec{Key: key, Hooks: 1 << hook, Within: within}, rule); err != nil {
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
		if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: 1, StartTicks: 7}, Hooks: 1 << hook, Within: within}, rule); err != nil {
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
