//go:build linux

package ebpf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// fakeKernelMap stands in for a BPF map and records every write in a log it
// shares with the other fakes, so a test can check the order of writes across
// maps.
type fakeKernelMap struct {
	name       string
	valueSize  uint32
	maxEntries uint32 // the budget map of the current object: 3 slots
	ops        *[]string
	data       map[any]any
	iterations int // how many times the map was iterated
}

func newFakeKernelMap(name string, valueSize uint32, ops *[]string) *fakeKernelMap {
	return &fakeKernelMap{name: name, valueSize: valueSize, maxEntries: 3, ops: ops, data: make(map[any]any)}
}

func (m *fakeKernelMap) ValueSize() uint32 { return m.valueSize }

func (m *fakeKernelMap) MaxEntries() uint32 { return m.maxEntries }

func (m *fakeKernelMap) Update(key, value any, _ ebpf.MapUpdateFlags) error {
	*m.ops = append(*m.ops, fmt.Sprintf("%s update %v", m.name, key))
	m.data[key] = value
	return nil
}

func (m *fakeKernelMap) Delete(key any) error {
	*m.ops = append(*m.ops, fmt.Sprintf("%s delete %v", m.name, key))
	if _, ok := m.data[key]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(m.data, key)
	return nil
}

func (m *fakeKernelMap) Lookup(key, valueOut any) error {
	v, ok := m.data[key]
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	reflect.ValueOf(valueOut).Elem().Set(reflect.ValueOf(v))
	return nil
}

type fakeIterator struct {
	keys, values []any
	next         int
}

func (m *fakeKernelMap) Iterate() mapIterator {
	m.iterations++
	it := &fakeIterator{}
	for k, v := range m.data {
		it.keys, it.values = append(it.keys, k), append(it.values, v)
	}
	return it
}

func (it *fakeIterator) Next(keyOut, valueOut any) bool {
	if it.next >= len(it.keys) {
		return false
	}
	reflect.ValueOf(keyOut).Elem().Set(reflect.ValueOf(it.keys[it.next]))
	reflect.ValueOf(valueOut).Elem().Set(reflect.ValueOf(it.values[it.next]))
	it.next++
	return true
}

func (it *fakeIterator) Err() error { return nil }

// The refresh writes the image map before it writes any tgid entry: an entry
// written first could meet an exec whose image the kernel does not know yet and
// be dropped, or, worse, an image written after it leaves a window in which the
// previous set is the one the kernel trusts.
func TestSyncProtectedTGIDsWritesImagesFirst(t *testing.T) {
	asTrustedOwner(t)
	dir := imageTestDir(t)
	agent := writeFile(t, filepath.Join(dir, "agentd"), "agent", 0o755)
	set := NewProtectedProcessSetFromConfig(ProtectedProcessConfig{ExePaths: []string{agent}, ReplaceDefaults: true})
	proc := fakeProc(t, map[uint32]fakeProcEntry{
		700: {exe: agent, comm: "agentd", uid: "999", mntns: hostNS, hostExe: true, start: 1234},
	})
	reportRunningImage(t)
	if err := os.Symlink("/proc/self", filepath.Join(proc, "1")); err != nil {
		t.Fatal(err)
	}

	var ops []string
	tm := &TraceManager{
		log:                log.New(io.Discard, "", 0),
		protected:          set,
		procRoot:           proc,
		execKeep:           true,
		protectedMap:       newFakeKernelMap("tgids", 8, &ops),
		protectedImagesMap: newFakeKernelMap("images", uint32(len(protectedImage{}.Unit))+8, &ops),
		protectedBudgetMap: newFakeKernelMap("budget", 8, &ops),
	}
	matched, err := tm.syncProtectedTGIDs()
	if err != nil || matched != 1 {
		t.Fatalf("sync: matched %d, error %v", matched, err)
	}
	firstImage := slices.IndexFunc(ops, func(op string) bool { return strings.HasPrefix(op, "images update") })
	firstTGID := slices.IndexFunc(ops, func(op string) bool { return op == "tgids update 700" })
	if firstImage < 0 || firstTGID < 0 || firstImage > firstTGID {
		t.Fatalf("the image map is written at %d and the first tgid entry at %d; operations:\n%s", firstImage, firstTGID, strings.Join(ops, "\n"))
	}
	// The budget follows the map: one entry written, so 767 inserts of 768, with
	// the limit written first so the kernel never gives back above the budget.
	limit := slices.Index(ops, fmt.Sprintf("budget update %d", protectedLimitSlot))
	budget := slices.Index(ops, fmt.Sprintf("budget update %d", protectedBudgetSlot))
	if limit < 0 || budget < 0 || limit > budget {
		t.Fatalf("limit written at %d and budget at %d, want the limit first; operations:\n%s", limit, budget, strings.Join(ops, "\n"))
	}
	for _, slot := range []uint32{protectedLimitSlot, protectedBudgetSlot} {
		if got := tm.protectedBudgetMap.(*fakeKernelMap).data[slot]; got != int64(maxInheritedFill-1) {
			t.Errorf("budget slot %d holds %v, want %d", slot, got, maxInheritedFill-1)
		}
	}
}

// reportRunningImage makes the host-binary check that fakeProc installs return
// the file each process runs, as the real one does.
func reportRunningImage(t *testing.T) {
	t.Helper()
	check := hostExeCheck
	hostExeCheck = func(procRoot, dir, link string, walk *exeWalk) (tri, string, os.FileInfo) {
		ok, path, _ := check(procRoot, dir, link, walk)
		running, _ := os.Stat(filepath.Join(dir, "exe"))
		return ok, path, running
	}
}

// The refresh writes an entry for a process the scan verified, and the kernel
// hooks for exec and exit act only on an entry that exists. A process that
// exec'd another image, exited or was replaced by a new process under the same
// PID after the scan must not keep the entry the write put back, for a process
// matched by a configured path and for one matched by name, and not when the
// map held an entry for that PID with other start ticks before the write.
func TestSyncProtectedTGIDsDropsProcessChangedAfterScan(t *testing.T) {
	asTrustedOwner(t)
	dir := imageTestDir(t)
	svc := writeFile(t, filepath.Join(dir, "svc"), "svc", 0o755)
	other := writeFile(t, filepath.Join(dir, "other"), "other", 0o755)
	prevDirs := trustedExeDirs
	trustedExeDirs = []string{dir + "/"}
	t.Cleanup(func() { trustedExeDirs = prevDirs })

	changes := map[string]func(t *testing.T, procDir string){
		"unchanged": func(*testing.T, string) {},
		"exec": func(t *testing.T, procDir string) {
			link := filepath.Join(procDir, "exe")
			if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, link); err != nil {
				t.Fatal(err)
			}
		},
		"exit": func(t *testing.T, procDir string) {
			if err := os.RemoveAll(procDir); err != nil {
				t.Fatal(err)
			}
		},
		"pid reused": func(t *testing.T, procDir string) {
			if err := os.WriteFile(filepath.Join(procDir, "stat"), statLineFlags("svc", 1235, 0), 0o644); err != nil {
				t.Fatal(err)
			}
		},
	}
	kinds := map[string]struct {
		set *ProtectedProcessSet
		uid string
	}{
		"configured path": {NewProtectedProcessSetFromConfig(ProtectedProcessConfig{ExePaths: []string{svc}, ReplaceDefaults: true}), "999"},
		"name":            {NewProtectedProcessSet([]string{"svc"}, nil), "0"},
	}
	for kind, k := range kinds {
		for change, apply := range changes {
			for _, held := range []bool{false, true} {
				name := kind + "/" + change
				if held {
					name += "/map holds other ticks"
				}
				t.Run(name, func(t *testing.T) {
					proc := fakeProc(t, map[uint32]fakeProcEntry{
						700: {exe: svc, comm: "svc", uid: k.uid, mntns: hostNS, hostExe: true, start: 1234},
					})
					reportRunningImage(t)
					if err := os.Symlink("/proc/self", filepath.Join(proc, "1")); err != nil {
						t.Fatal(err)
					}
					beforeProtectedPut = func(tgid uint32) {
						if tgid == 700 {
							apply(t, filepath.Join(proc, "700"))
						}
					}
					t.Cleanup(func() { beforeProtectedPut = nil })
					var ops []string
					tm := &TraceManager{
						log:                log.New(io.Discard, "", 0),
						protected:          k.set,
						procRoot:           proc,
						execKeep:           true,
						protectedMap:       newFakeKernelMap("tgids", 8, &ops),
						protectedImagesMap: newFakeKernelMap("images", uint32(len(protectedImage{}.Unit))+8, &ops),
						protectedBudgetMap: newFakeKernelMap("budget", 8, &ops),
					}
					kernel := tm.protectedMap.(*fakeKernelMap).data
					if held {
						kernel[uint32(700)] = uint64(1200) // an earlier process with this PID
					}
					if matched, err := tm.syncProtectedTGIDs(); err != nil || matched != 1 {
						t.Fatalf("sync: matched %d, error %v", matched, err)
					}
					if change == "unchanged" {
						if kernel[uint32(700)] != uint64(1234) || tm.protectedTGIDs[700] != 1234 {
							t.Fatalf("a process that did not change lost its entry: kernel %v, kept %v", kernel, tm.protectedTGIDs)
						}
						return
					}
					if len(kernel) != 0 || len(tm.protectedTGIDs) != 0 {
						t.Fatalf("entry left for a process that changed after the scan: kernel %v, kept %v\n%s", kernel, tm.protectedTGIDs, strings.Join(ops, "\n"))
					}
					if !slices.Contains(ops, "tgids delete 700") {
						t.Fatalf("the entry was not deleted after the write; operations:\n%s", strings.Join(ops, "\n"))
					}
				})
			}
		}
	}
}

// A process the scan read as root can call setuid before the refresh writes its
// entry, and then the kernel hook for setuid has no entry to drop: the refresh
// reads the UIDs again after the write and applies the rule of that hook. An
// image for root alone loses the entry; one that keeps it through its own switch
// of user (the OpenSSH names), a configured path and a child of PID 1 do not.
func TestSyncProtectedTGIDsAppliesTheSetuidRuleAfterTheWrite(t *testing.T) {
	asTrustedOwner(t)
	dir := imageTestDir(t)
	svc := writeFile(t, filepath.Join(dir, "svc"), "svc", 0o755)
	sshd := writeFile(t, filepath.Join(dir, "sshd"), "sshd", 0o755)
	prevDirs := trustedExeDirs
	trustedExeDirs = []string{dir + "/"}
	t.Cleanup(func() { trustedExeDirs = prevDirs })

	byName := NewProtectedProcessSet([]string{"svc"}, nil)
	byPath := NewProtectedProcessSetFromConfig(ProtectedProcessConfig{ExePaths: []string{svc}, ReplaceDefaults: true})
	for _, tc := range []struct {
		name  string
		set   *ProtectedProcessSet
		exe   string
		to    string // UID of the process after the scan, "" = no status file
		ppid  uint32
		stays bool
	}{
		{"name, switched to a user", byName, svc, "33", 800, false},
		{"name, status unreadable", byName, svc, "", 800, false},
		{"name, still root", byName, svc, "0", 800, true},
		{"name, child of PID 1", byName, svc, "33", 1, true},
		{"OpenSSH name", byName, sshd, "33", 800, true},
		{"configured path", byPath, svc, "999", 800, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			comm := filepath.Base(tc.exe)
			proc := fakeProc(t, map[uint32]fakeProcEntry{
				700: {exe: tc.exe, comm: comm, uid: "0", mntns: hostNS, hostExe: true, start: 1234, ppid: tc.ppid},
			})
			reportRunningImage(t)
			if err := os.Symlink("/proc/self", filepath.Join(proc, "1")); err != nil {
				t.Fatal(err)
			}
			status := filepath.Join(proc, "700", "status")
			beforeProtectedPut = func(tgid uint32) {
				var err error
				if tc.to == "" {
					err = os.Remove(status)
				} else {
					body := fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t%[3]s\t%[3]s\t%[3]s\t%[3]s\n", comm, tc.ppid, tc.to)
					err = os.WriteFile(status, []byte(body), 0o644)
				}
				if err != nil {
					t.Error(err)
				}
			}
			t.Cleanup(func() { beforeProtectedPut = nil })
			var ops []string
			tm := &TraceManager{
				log:                log.New(io.Discard, "", 0),
				protected:          tc.set,
				procRoot:           proc,
				execKeep:           true,
				protectedMap:       newFakeKernelMap("tgids", 8, &ops),
				protectedImagesMap: newFakeKernelMap("images", uint32(len(protectedImage{}.Unit))+8, &ops),
				protectedBudgetMap: newFakeKernelMap("budget", 8, &ops),
			}
			if matched, err := tm.syncProtectedTGIDs(); err != nil || matched != 1 {
				t.Fatalf("sync: matched %d, error %v", matched, err)
			}
			kernel := tm.protectedMap.(*fakeKernelMap).data
			if tc.stays {
				if kernel[uint32(700)] != uint64(1234) || tm.protectedTGIDs[700] != 1234 {
					t.Fatalf("the entry was dropped: kernel %v, kept %v", kernel, tm.protectedTGIDs)
				}
				return
			}
			if len(kernel) != 0 || len(tm.protectedTGIDs) != 0 || !slices.Contains(ops, "tgids delete 700") {
				t.Fatalf("entry left for a process that gave up root: kernel %v, kept %v\n%s", kernel, tm.protectedTGIDs, strings.Join(ops, "\n"))
			}
		})
	}
}

// Fork inheritance is turned off before the fork probe attaches when the exec
// probe is not linked, and the kernel is told: budget and limit both 0, so the
// units it gives back at exit cannot raise it.
func TestDisableInheritWithoutExec(t *testing.T) {
	var ops []string
	budget := newFakeKernelMap("budget", 8, &ops)
	tm := &TraceManager{log: log.New(io.Discard, "", 0), execKeep: true, protectedBudgetMap: budget, protectedTGIDs: map[uint32]uint64{1: 1, 2: 2}}

	tm.disableInheritWithoutExec("sched_process_exec")
	tm.linkNames = []string{"sched_process_exec"}
	tm.disableInheritWithoutExec("sched_process_fork")
	if !tm.execKeep || len(ops) != 0 {
		t.Fatalf("inheritance turned off with the exec probe linked or for another probe: keep %t, operations %v", tm.execKeep, ops)
	}

	tm.linkNames = []string{"sched_process_exit"}
	tm.disableInheritWithoutExec("sched_process_exit")
	if !tm.execKeep {
		t.Fatal("inheritance turned off before the fork probe")
	}
	tm.disableInheritWithoutExec("sched_process_fork")
	if tm.execKeep {
		t.Fatal("the fork probe attaches without the exec probe and inheritance is still on")
	}
	for _, slot := range []uint32{protectedLimitSlot, protectedBudgetSlot} {
		if got := budget.data[slot]; got != int64(0) {
			t.Errorf("budget slot %d holds %v after inheritance went off, want 0", slot, got)
		}
	}
	if ops[0] != fmt.Sprintf("budget update %d", protectedLimitSlot) {
		t.Errorf("the limit is not written first: %v", ops)
	}
	// An object without the budget map has nothing to tell.
	bare := &TraceManager{log: log.New(io.Discard, "", 0), execKeep: true}
	bare.disableInheritWithoutExec("sched_process_fork")
	if bare.execKeep {
		t.Error("inheritance stays on without the exec probe when the object has no budget map")
	}
}

// The budget the refresh writes leaves room below the map's capacity for the
// entries it writes itself, and is 0 whenever the exec keep is off.
func TestUpdateProtectedBudgetValues(t *testing.T) {
	for _, tc := range []struct {
		entries int
		keep    bool
		want    int64
	}{{0, true, 768}, {10, true, 758}, {768, true, 0}, {10, false, 0}} {
		var ops []string
		budget := newFakeKernelMap("budget", 8, &ops)
		tm := &TraceManager{log: log.New(io.Discard, "", 0), execKeep: tc.keep, protectedBudgetMap: budget}
		tm.updateProtectedBudget(tc.entries)
		for _, slot := range []uint32{protectedLimitSlot, protectedBudgetSlot} {
			if got := budget.data[slot]; got != tc.want {
				t.Errorf("%d entries, keep %t: slot %d holds %v, want %d", tc.entries, tc.keep, slot, got, tc.want)
			}
		}
	}
	// A failing write is logged and does not stop the other slot.
	failing := &failingMap{fakeKernelMap: newFakeKernelMap("budget", 8, new([]string))}
	tm := &TraceManager{log: log.New(io.Discard, "", 0), execKeep: true, protectedBudgetMap: failing}
	tm.updateProtectedBudget(0)
	if _, ok := failing.data[protectedBudgetSlot]; !ok {
		t.Error("the budget was not written after the limit failed")
	}
}

// An object with a two-slot budget map has no limit slot: the refresh leaves it
// out, so the kernel's refusal of the write never reaches the log.
func TestUpdateProtectedBudgetOnTwoSlotMap(t *testing.T) {
	var out bytes.Buffer
	budget := newFakeKernelMap("budget", 8, new([]string))
	budget.maxEntries = 2
	tm := &TraceManager{log: log.New(&out, "", 0), protectedBudgetMap: arrayMap{budget}}
	for range 3 {
		tm.updateProtectedBudget(5)
	}
	if out.Len() != 0 {
		t.Fatalf("the refresh logged:\n%s", out.String())
	}
	if got := budget.data[protectedBudgetSlot]; got != int64(0) {
		t.Fatalf("budget slot holds %v, want 0", got)
	}
}

// arrayMap refuses a key past the capacity, as the kernel does for an array.
type arrayMap struct{ *fakeKernelMap }

func (m arrayMap) Update(key, value any, flags ebpf.MapUpdateFlags) error {
	if k, ok := key.(uint32); ok && k >= m.maxEntries {
		return unix.E2BIG
	}
	return m.fakeKernelMap.Update(key, value, flags)
}

type failingMap struct{ *fakeKernelMap }

func (m *failingMap) Update(key, value any, flags ebpf.MapUpdateFlags) error {
	if key == protectedLimitSlot {
		return errors.New("full")
	}
	return m.fakeKernelMap.Update(key, value, flags)
}

// The periodic refresh watches again the directories of trusted files that did
// not exist, or were moved, and the change of a file in one of them refreshes
// the images at once.
func TestRefreshOnTickRearmsTheWatch(t *testing.T) {
	asTrustedOwner(t)
	base := imageTestDir(t)
	dir := filepath.Join(base, "later")
	agent := filepath.Join(dir, "agentd")
	set := NewProtectedProcessSetFromConfig(ProtectedProcessConfig{ExePaths: []string{agent}, ReplaceDefaults: true})
	proc := selfProc(t)
	w, err := watchProtectedImages(set, proc)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	var ops []string
	images := newFakeKernelMap("images", 56, &ops)
	tm := &TraceManager{
		log:                log.New(io.Discard, "", 0),
		protected:          set,
		procRoot:           proc,
		execKeep:           true,
		protectedMap:       newFakeKernelMap("tgids", 8, &ops),
		protectedImagesMap: images,
		protectedBudgetMap: newFakeKernelMap("budget", 8, &ops),
	}
	tm.refreshOnTick(w)
	if w.armedDirs() != 0 || len(images.data) != 0 {
		t.Fatalf("a directory that does not exist is watched (%d) or has an image (%d)", w.armedDirs(), len(images.data))
	}
	writeFile(t, agent, "agent", 0o755) // creates the directory too
	tm.refreshOnTick(w)
	if w.armedDirs() != 1 {
		t.Fatalf("%d directories watched after the refresh, want 1", w.armedDirs())
	}
	if len(images.data) != 1 {
		t.Fatalf("the image of the new file was not written: %d images", len(images.data))
	}
	// The directory is watched now: the replacement of the file refreshes the
	// image set between two ticks.
	select {
	case <-w.changed:
	default:
	}
	if err := os.Rename(writeFile(t, agent+".new", "new agent", 0o755), agent); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.changed:
	case <-time.After(5 * time.Second):
		t.Fatal("the replacement of a trusted file did not signal")
	}
	tm.refreshOnChange(w)
	if len(images.data) != 1 {
		t.Fatalf("after the replacement the map holds %d images, want the new one alone", len(images.data))
	}
}

// The refresh that follows a change walks the configured paths again before it
// arms the watch: the symlink at the end of a path that was retargeted leads to
// a directory that is watched at once, not at the next ticks.
func TestRefreshOnChangeWatchesWhereARetargetedSymlinkLeads(t *testing.T) {
	asTrustedOwner(t)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(base, "bin")
	first := writeFile(t, filepath.Join(base, "release1", "agentd-1"), "agent 1", 0o755)
	second := writeFile(t, filepath.Join(base, "release2", "agentd-2"), "agent 2", 0o755)
	writeFile(t, filepath.Join(bin, "placeholder"), "x", 0o755)
	link := filepath.Join(bin, "agentd")
	if err := os.Symlink(first, link); err != nil {
		t.Fatal(err)
	}
	set := NewProtectedProcessSetFromConfig(ProtectedProcessConfig{ExePaths: []string{link}, ReplaceDefaults: true})
	proc := selfProc(t)
	w, err := watchProtectedImages(set, proc)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	tm := &TraceManager{log: log.New(io.Discard, "", 0), protected: set, procRoot: proc}
	tm.refreshOnChange(w)
	if n := w.armedDirs(); n != 2 {
		t.Fatalf("%d directories armed, want the one of the path and the one of its target", n)
	}

	retargetLink(t, link, second)
	tm.refreshOnChange(w)
	signalAfterWriting(t, w, second)
}

// A burst of renames of a trusted file refreshes the images a few times, not
// once per rename, and the image of the last file is in the map when it ends.
func TestProtectedRefreshLoopLimitsChangeRefreshes(t *testing.T) {
	asTrustedOwner(t)
	prevTick := protectedTickEvery
	protectedTickEvery = time.Hour // only changes refresh
	t.Cleanup(func() { protectedTickEvery = prevTick })
	dir := imageTestDir(t)
	agent := writeFile(t, filepath.Join(dir, "agentd"), "agent", 0o755)
	const renames = 20
	for i := range renames {
		writeFile(t, fmt.Sprintf("%s.%d", agent, i), fmt.Sprintf("agent %d", i), 0o755)
	}
	config := ProtectedProcessConfig{ExePaths: []string{agent}, ReplaceDefaults: true}
	proc := selfProc(t)
	var ops, mapOps []string
	images := &lockedKernelMap{m: newFakeKernelMap("images", uint32(len(protectedImage{}.Unit))+8, &ops)}
	tm := &TraceManager{
		log:                log.New(io.Discard, "", 0),
		protected:          NewProtectedProcessSetFromConfig(config),
		procRoot:           proc,
		execKeep:           true,
		protectedMap:       newFakeKernelMap("tgids", 8, &mapOps),
		protectedImagesMap: images,
		protectedBudgetMap: newFakeKernelMap("budget", 8, &mapOps),
	}
	// applied waits for the image of the file now at the path.
	applied := func(within time.Duration) bool {
		t.Helper()
		want := NewProtectedProcessSetFromConfig(config).kernelImages(proc, nil)
		if len(want) != 1 {
			t.Fatalf("the file at the path has %d images, want 1", len(want))
		}
		for deadline := time.Now().Add(within); ; time.Sleep(10 * time.Millisecond) {
			held := false
			for key := range want {
				held = images.holds(key)
			}
			if held || time.Now().After(deadline) {
				return held
			}
		}
	}
	replace := func(from string) {
		if err := os.Rename(from, agent); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	tm.wg.Add(1)
	go tm.protectedRefreshLoop(done)
	defer func() {
		close(done)
		tm.wg.Wait()
	}()
	// Replace the file until a change is seen: the loop has armed its watch.
	for i := 0; ; i++ {
		replace(writeFile(t, fmt.Sprintf("%s.probe%d", agent, i), fmt.Sprintf("probe %d", i), 0o755))
		if applied(3 * time.Second) {
			break
		}
		if i == 10 {
			t.Fatal("no change to the file was applied")
		}
	}

	start := time.Now() // before the count, so the time covers every refresh counted
	before := images.iterated()
	for i := range renames {
		replace(fmt.Sprintf("%s.%d", agent, i))
		time.Sleep(10 * time.Millisecond)
	}
	if !applied(30 * time.Second) {
		t.Fatalf("the image of the last file is not in the map after %d refreshes", images.iterated()-before)
	}
	got, most := images.iterated()-before, 1+int(time.Since(start)/protectedChangeGap)
	if got > most {
		t.Errorf("%d refreshes for %d renames, want at most one per %v (%d)", got, renames, protectedChangeGap, most)
	}
}

// lockedKernelMap lets a test read a fake map while the loop writes it.
type lockedKernelMap struct {
	mu sync.Mutex
	m  *fakeKernelMap
}

func (l *lockedKernelMap) ValueSize() uint32  { return l.m.valueSize }
func (l *lockedKernelMap) MaxEntries() uint32 { return l.m.maxEntries }

func (l *lockedKernelMap) Update(key, value any, flags ebpf.MapUpdateFlags) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.Update(key, value, flags)
}

func (l *lockedKernelMap) Delete(key any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.Delete(key)
}

func (l *lockedKernelMap) Lookup(key, valueOut any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.Lookup(key, valueOut)
}

func (l *lockedKernelMap) Iterate() mapIterator {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.Iterate()
}

func (l *lockedKernelMap) holds(key any) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.m.data[key]
	return ok
}

func (l *lockedKernelMap) iterated() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.iterations
}

// The refresh keeps the entry of a process it cannot read to the end, and adds
// none for one that has no entry.
func TestSyncProtectedTGIDsKeepsTheEntryOfAnUnsettledProcess(t *testing.T) {
	asTrustedOwner(t)
	agent := writeFile(t, filepath.Join(imageTestDir(t), "agentd"), "agent", 0o755)
	entry := func(start uint64) fakeProcEntry {
		return fakeProcEntry{exe: agent, comm: "agentd", uid: "999", mntns: hostNS, hostExe: true, start: start}
	}
	proc := fakeProc(t, map[uint32]fakeProcEntry{700: entry(1234), 701: entry(1235)})
	reportRunningImage(t)
	var ops []string
	kernel := newFakeKernelMap("tgids", 8, &ops)
	tm := &TraceManager{
		log: log.New(io.Discard, "", 0), procRoot: proc, protectedMap: kernel,
		protected: NewProtectedProcessSetFromConfig(ProtectedProcessConfig{ExePaths: []string{agent}, ReplaceDefaults: true}),
	}
	entries := func() []uint32 {
		t.Helper()
		if _, err := tm.syncProtectedTGIDs(); err != nil {
			t.Fatal(err)
		}
		return slices.Sorted(maps.Keys(tm.protectedTGIDs))
	}
	// An environment shorter than the process's own reads as not settled.
	short := func(pid string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(proc, pid, "environ"), []byte("A=1\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	short("701")
	if got := entries(); !slices.Equal(got, []uint32{700}) {
		t.Fatalf("entries %v, want 700 alone", got)
	}
	short("700")
	if got := entries(); !slices.Equal(got, []uint32{700}) || kernel.data[uint32(700)] != uint64(1234) {
		t.Fatalf("entries %v (%v) while 700 is unsettled, want its entry kept", got, kernel.data[uint32(700)])
	}
}

// The log line for a replaced image says to restart the process after the fix,
// not to change the owner of a file that is gone.
func TestNoteUntrustedHintForReplacedImage(t *testing.T) {
	var out bytes.Buffer
	tm := &TraceManager{log: log.New(&out, "", 0)}
	tm.noteUntrusted([]string{"/usr/sbin/sshd (deleted)", "/usr/local/bin/kubelet"})
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		deleted := strings.HasPrefix(line, "/usr/sbin/sshd (deleted)")
		if deleted != strings.Contains(line, "restart the process") || deleted == strings.Contains(line, "make root the owner") {
			t.Errorf("wrong hint for %q", line)
		}
	}
}

// A protected process whose file an account other than root can write is not
// protected: the refresh says so once for each path, forgets a path that was
// fixed and says so again when it comes back.
func TestSyncProtectedTGIDsReportsUntrustedOwnerOnce(t *testing.T) {
	const path = "/usr/local/bin/kubelet"
	proc := fakeProc(t, map[uint32]fakeProcEntry{
		700: {exe: path, comm: "kubelet", uid: "0", mntns: hostNS, start: 1234, untrusted: path},
	})
	var out bytes.Buffer
	var ops []string
	tm := &TraceManager{log: log.New(&out, "", 0), protected: NewProtectedProcessSet(nil, nil), procRoot: proc, protectedMap: newFakeKernelMap("tgids", 8, &ops)}
	reports := func() int {
		t.Helper()
		if _, err := tm.syncProtectedTGIDs(); err != nil {
			t.Fatal(err)
		}
		return strings.Count(out.String(), path+" can be written by an account other than root")
	}
	if n := reports(); n != 1 {
		t.Fatalf("the first scan reported the path %d times, want 1:\n%s", n, out.String())
	}
	if n := reports(); n != 1 {
		t.Fatalf("the next scan reported it again (%d lines in all)", n)
	}
	if got := sortedKeys(tm.protectedUntrusted); !slices.Equal(got, []string{path}) {
		t.Fatalf("untrusted set %v, want [%s]", got, path)
	}
	dir := filepath.Join(proc, "700")
	if err := os.Remove(filepath.Join(dir, "fake_untrusted")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fake_host_exe"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if n := reports(); n != 1 || len(tm.protectedUntrusted) != 0 {
		t.Fatalf("after the fix: %d lines, untrusted %v, want the set empty", n, sortedKeys(tm.protectedUntrusted))
	}
	if err := os.Remove(filepath.Join(dir, "fake_host_exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fake_untrusted"), []byte(path), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := reports(); n != 2 {
		t.Fatalf("a path that came back was reported %d times in all, want 2", n)
	}
}

// The environment of another user's process is read from its memory. A loader
// variable there takes the protection from a path bound to a unit; under a plain
// path the process stays protected and the variable is logged once.
func TestLoaderVariableOfAnotherUsersProcess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file of mode 0")
	}
	const plain, bound = "/opt/svc/plain", "/opt/svc/bound"
	const set, clean = "A=1\x00LD_LIBRARY_PATH=/opt/svc/lib\x00", "A=1\x00"
	for _, tc := range []struct {
		name, exe, env string
		err            error
		protected      bool
		logged         bool
		loading        bool // the kernel has not set the start of the code
	}{
		{"plain path, variable set", plain, set, nil, true, true, false},
		{"plain path, no variable", plain, clean, nil, true, false, false},
		{"plain path, memory unreadable", plain, "", syscall.ESRCH, true, false, false},
		{"unit path, variable set", bound, set, nil, false, false, false},
		{"unit path, no variable", bound, clean, nil, true, false, false},
		{"unit path, ptrace_scope=3", bound, "", syscall.EPERM, true, false, false},
		{"unit path, memory unreadable", bound, "", syscall.ESRCH, false, false, false},
		{"unit path, never loaded", bound, "", nil, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The stat record describes an environment of the size of clean or set.
			length := tc.env
			if tc.err != nil {
				length = clean
			}
			proc := fakeProc(t, map[uint32]fakeProcEntry{
				1:   hostDaemon("/usr/lib/systemd/systemd", "systemd", 1),
				300: {exe: tc.exe, comm: "svc", uid: "999", mntns: hostNS, hostExe: true, start: 5, env: length, cgroup: "0::/system.slice/svc.service\n"},
			})
			if tc.loading {
				stat := filepath.Join(proc, "300", "stat")
				record, err := os.ReadFile(stat)
				if err != nil {
					t.Fatal(err)
				}
				fields := strings.Fields(string(record))
				fields[25] = "0"
				if err := os.WriteFile(stat, []byte(strings.Join(fields, " ")), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			// A unit-bound path counts only while untraced.
			status := filepath.Join(proc, "300", "status")
			data, err := os.ReadFile(status)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(status, append(data, "TracerPid:\t0\n"...), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(proc, "300", "environ"), 0); err != nil {
				t.Fatal(err)
			}
			stubEnvMemory(t, tc.env, tc.err)
			s := NewProtectedProcessSet(nil, []string{plain, bound + "@svc.service"})
			var lines strings.Builder
			tm := &TraceManager{log: log.New(&lines, "", 0), protected: s}
			for range 2 {
				got, notes, err := s.scanProtectedTGIDs(proc, os.Getpid())
				if err != nil {
					t.Fatal(err)
				}
				if protected := slices.ContainsFunc(got, func(p protectedTGID) bool { return p.tgid == 300 }); protected != tc.protected {
					t.Errorf("protected %t, want %t (%+v)", protected, tc.protected, notes)
				}
				tm.noteLoader(notes.loader)
			}
			if said := strings.Count(lines.String(), "LD_LIBRARY_PATH"); said != map[bool]int{true: 1}[tc.logged] {
				t.Errorf("logged %d times: %q", said, lines.String())
			}
		})
	}
}
