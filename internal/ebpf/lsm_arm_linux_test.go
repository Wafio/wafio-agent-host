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
