//go:build linux && amd64

package ebpf

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// lsmTablesLab attaches wafio_lsm.o without the trace object.
func lsmTablesLab(t *testing.T) (*TraceManager, *lsmMaps) {
	t.Helper()
	l, err := loadLSM(filepath.Join(killBlockingLab(t), lsmObjectName), newLSMProtectedMap(t), newLSMTraceConfig(t, lsmTraceAll), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	tm := quietManager(l)
	t.Cleanup(tm.stopLSM)
	return tm, l
}

// An unlink or a rename that runs while the policies change, twice, is judged by those from
// before the change: refused when they name it, whatever the slots hold by then, and else
// not. The second change waits for the call.
func TestKernelLSMJudgesByOneVersion(t *testing.T) {
	tm, l := lsmTablesLab(t)
	prog, ctl := holdProgram(t, cebpf.Kprobe, 2000)
	// A hook asks for the process name after it read which slots apply and before it reads
	// the names, the paths and the slots.
	lk, err := link.Kprobe("bpf_get_current_comm", prog, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lk.Close() })
	last, giveBack := keepACPUFree(t)
	defer giveBack()

	dir := t.TempDir()
	file, elsewhere := filepath.Join(dir, "f"), t.TempDir()+"/"
	kill := func(id uint32, event, path string, uid *uint32) *EnforcementPolicy {
		return lsmKill(id, EnforcementPolicy{EventTypes: []string{event}, MatchFilename: path, MatchUID: uid,
			MatchComm: filepath.Base(testBinary(t)), MatchCommMode: CommMatchExact})
	}
	nobody := uint32(54321)
	for _, tc := range []struct {
		name, op             string
		before, after, third []*EnforcementPolicy
		want                 string
	}{
		{
			"named by none", "unlink " + file,
			[]*EnforcementPolicy{kill(1, "unlink", dir+"/", &nobody)},
			[]*EnforcementPolicy{kill(1, "chmod", dir+"/", nil)},
			[]*EnforcementPolicy{kill(1, "chmod", dir+"/", nil), kill(2, "chmod", elsewhere, nil)}, "ok",
		},
		{
			"named by all", "unlink " + file,
			[]*EnforcementPolicy{kill(2, "unlink", dir+"/", nil)},
			[]*EnforcementPolicy{kill(1, "chmod", elsewhere, nil), kill(2, "unlink", dir+"/", nil)},
			[]*EnforcementPolicy{kill(1, "chmod", elsewhere, nil), kill(3, "unlink", dir+"/", nil)}, "EPERM",
		},
		{
			"one name by the first, the other by the rest", "rename " + file + " " + elsewhere + "f",
			[]*EnforcementPolicy{kill(1, "rename", elsewhere, nil)},
			[]*EnforcementPolicy{kill(1, "chmod", elsewhere, nil), kill(2, "rename", dir+"/", nil)},
			[]*EnforcementPolicy{kill(1, "chmod", elsewhere, nil), kill(3, "rename", dir+"/", nil)}, "EPERM",
		},
	} {
		writeFile(t, file, "", 0o600)
		tm.writeLSM(lsmTablesOf(tc.before...))
		waitForFreeSet(l)
		if err := ctl.Put(uint32(0), holdCtl{}); err != nil {
			t.Fatal(err)
		}
		changed := make(chan struct{})
		got := runLSMHelper(t, []string{tc.op}, func(pid uint32, _ uint64) {
			onEveryThread(t, int(pid), &last)
			if err := ctl.Put(uint32(0), holdCtl{TGID: pid}); err != nil {
				t.Fatal(err)
			}
			go func() {
				defer close(changed)
				var state holdCtl
				for state.Runs == 0 {
					_ = ctl.Lookup(uint32(0), &state)
				}
				tm.writeLSM(lsmTablesOf(tc.after...))
				tm.writeLSM(lsmTablesOf(tc.third...))
				time.Sleep(50 * time.Millisecond)
				if ids, _, _, _ := tm.lsmStatus(); len(ids) != len(tc.after) || tm.lsmSettled(time.After(0)) {
					t.Errorf("%s: %v in force before the call ended", tc.name, ids)
				}
				_ = ctl.Put(uint32(0), holdCtl{Runs: 1, Release: 1, TGID: pid})
			}()
		})
		<-changed
		if got[0] != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got[0], tc.want)
		}
		waitForFreeSet(l)
		l.mu.Lock()
		if !lsmTablesEqual(*l.last, lsmTablesOf(tc.third...)) {
			t.Errorf("%s: the last change never came into force", tc.name)
		}
		l.mu.Unlock()
	}
}

// lsmTablesOf compiles the policies.
func lsmTablesOf(policies ...*EnforcementPolicy) lsmTables {
	set := map[uint32]*EnforcementPolicy{}
	for _, p := range policies {
		set[p.ID] = p
	}
	return compileLSMTables(set)
}

// While the policies change over and over, an operation that every version names is refused
// each time and one that none names never is. An armed chain refuses its step throughout.
func TestKernelLSMChangesUnderLoad(t *testing.T) {
	tm, _ := lsmTablesLab(t)
	tm.correlationKills.Store(true)
	named, free := t.TempDir()+"/", t.TempDir()+"/"
	comm, nobody := filepath.Base(testBinary(t)), uint32(54321)
	kill := func(id uint32, p EnforcementPolicy) *EnforcementPolicy {
		p.EventTypes = append(p.EventTypes, "chmod")
		return lsmKill(id, p)
	}
	versions := []lsmTables{
		lsmTablesOf(kill(1, EnforcementPolicy{MatchFilename: named})),
		lsmTablesOf(kill(1, EnforcementPolicy{MatchFilename: free, MatchUID: &nobody}), kill(2, EnforcementPolicy{MatchFilename: named, MatchComm: comm, MatchCommMode: CommMatchExact})),
		lsmTablesOf(kill(1, EnforcementPolicy{MatchFilename: free, MatchComm: "another"}), kill(3, EnforcementPolicy{MatchFilename: free + "other," + named})),
		lsmTablesOf(lsmKill(1, EnforcementPolicy{EventTypes: []string{"unlink"}, MatchFilename: free}), kill(2, EnforcementPolicy{MatchFilename: free, MatchUID: &nobody}),
			kill(4, EnforcementPolicy{MatchFilename: named, MatchComm: "another," + comm, MatchCommMode: CommMatchExact})),
	}
	tm.writeLSM(versions[0])
	done, changes := make(chan struct{}), 0
	var wg sync.WaitGroup
	wg.Go(func() {
		for ; ; changes++ {
			select {
			case <-done:
				return
			default:
				tm.writeLSM(versions[changes%len(versions)])
				tm.lsmSettled(nil)
			}
		}
	})
	var helpers sync.WaitGroup
	for i := range 3 {
		files := []string{filepath.Join(named, fmt.Sprint(i)), filepath.Join(free, fmt.Sprint(i))}
		for _, file := range files {
			writeFile(t, file, "", 0o600)
		}
		helpers.Go(func() {
			got := runLSMHelper(t, []string{"judge " + strings.Join(files, " ")}, func(pid uint32, ticks uint64) {
				if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{TGID: pid, StartTicks: ticks}, Hooks: 1 << lsmHookRename, Within: time.Minute}, "chain", nil); err != nil {
					t.Error(err)
				}
			})
			if got[0] != "ok" {
				t.Error(got[0])
			}
		})
	}
	helpers.Wait()
	close(done)
	wg.Wait()
	t.Logf("%d changes", changes)
	if changes < 20 {
		t.Errorf("the policies changed only %d times", changes)
	}
}

// While the kernel cannot attach the object, detach it or free a set of tables, the switch,
// the policy changes, the status and the kills go on, blocking off refuses nothing, and in
// the end all is as the last change wants it.
func TestKernelKillBlockingDuringALongGracePeriod(t *testing.T) {
	tm := startKillBlocking(t, killBlockingLab(t), TraceManagerConfig{})
	bin, tmp := switchProgram(t), t.TempDir()
	victim := filepath.Join(tmp, "victim")
	policies := func(more uint32) []EnforcementPolicy {
		return []EnforcementPolicy{switchPolicy(1, victim), switchPolicy(1+more, filepath.Join(tmp, fmt.Sprint(more)))}
	}
	if err := tm.ReplacePolicies(policies(1)); err != nil {
		t.Fatal(err)
	}
	on, off := true, false
	during := func(release func(), steps map[string]func(), order ...string) {
		t.Helper()
		for _, name := range order {
			changed := make(chan time.Duration, 1)
			go func() {
				start := time.Now()
				steps[name]()
				changed <- time.Since(start)
			}()
			time.Sleep(20 * time.Millisecond) // the change is at work
			start := time.Now()
			_ = tm.Status()
			status := time.Since(start)
			_, kill := breakPolicy(t, bin, victim)
			took := <-changed
			t.Logf("%s took %s, a status meanwhile %s, a kill %s, settled %t", name, took, status, kill, tm.lsmSettled(time.After(0)))
			if took > demandWait+time.Second || status > time.Second || kill > 2*time.Second {
				t.Errorf("%s: too slow", name)
			}
		}
		release()
		blockingSettled(t, tm)
	}
	push := func(more uint32) func() {
		return func() {
			if err := tm.ReplacePolicies(policies(more)); err != nil {
				t.Error(err)
			}
		}
	}
	steps := map[string]func(){
		"on": func() { tm.SetKillBlocking(&on) }, "off": func() { tm.SetKillBlocking(&off) },
		"a policy": push(2), "another policy": push(3), "a third policy": push(4),
	}
	during(holdGracePeriod(t), steps, "on", "a policy", "off", "on")
	checkBlocking(t, tm, "on after a long load", bin, victim, LSMStateActive, []uint32{1, 3})
	during(holdGracePeriod(t), steps, "another policy", "a third policy")
	checkBlocking(t, tm, "policies after a long wait", bin, victim, LSMStateActive, []uint32{1, 5})

	release := holdGracePeriod(t)
	steps["off"]()
	checkBlockingNow(t, tm, "off during the detach", bin, victim, LSMStateOff, nil)
	during(release, steps, "on")
	checkBlocking(t, tm, "on after a long detach", bin, victim, LSMStateActive, []uint32{1, 5})

	release = holdGracePeriod(t)
	start := time.Now()
	tm.mu.Lock()
	tm.stopLSM()
	tm.mu.Unlock()
	if took := time.Since(start); took > demandWait+time.Second {
		t.Errorf("the end of the run waited %s for the object", took)
	}
	release()
	tm.lsmSettled(nil)
}
