//go:build linux && amd64

package ebpf

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

const (
	refusedPort      = 4444
	refusedName      = "wafio-refused" // of the process: a worker of io_uring has another
	refusedHelperEnv = "WAFIO_REFUSED_CALL_HELPER"

	uringRenameat, uringUnlinkat, uringSymlinkat, uringLinkat = 35, 36, 38, 39
)

// refusedCall is a call that a Kill policy with full coverage names, and the way a process
// makes it (refusedCallHelper).
type refusedCall struct {
	how  string
	typ  uint32
	call uint32 // TRACE_CALL_*
	// allowed: the types of its events when nothing refuses it, if not typ alone.
	allowed []uint32
	// blockingOnly: a refusal leaves its event only while Kill blocking is on.
	blockingOnly bool
	// uncached: the call names a file that the kernel has to look up (freshLayers). It asks
	// first whether the call may create one, so through io_uring and from 32-bit code a
	// refusal leaves one more event.
	uncached bool
}

// mark is what the description of its event ends with. That of a link says so itself.
func (c refusedCall) mark() string {
	if c.call == traceCallLink || c.call == traceCallSymlink {
		return ""
	}
	return traceCallNames[c.call]
}

var refusedCalls = []refusedCall{
	{how: "connect", typ: TraceConnect},
	{how: "connect of UDP", typ: TraceConnect},
	{how: "connect through io_uring", typ: TraceConnect, call: 24},
	{how: "connect in a worker of io_uring", typ: TraceConnect, call: 24},
	{how: "connect of MPTCP through io_uring", typ: TraceConnect, call: 24},
	{how: "connect of UDP through io_uring", typ: TraceConnect, call: 24},
	{how: "connect over IPv6 through io_uring", typ: TraceConnect, call: 24},
	{how: "connect to a mapped address through io_uring", typ: TraceConnect, call: 24},
	{how: "32-bit connect", typ: TraceConnect, call: 24},
	{how: "32-bit connect of UDP", typ: TraceConnect, call: 24},

	{how: "sendto", typ: TraceSendto},
	{how: "sendmsg", typ: TraceSendto, call: 17, blockingOnly: true},
	{how: "sendmmsg", typ: TraceSendto, call: 17, blockingOnly: true},
	{how: "sendmsg over IPv6", typ: TraceSendto, call: 17, blockingOnly: true},
	{how: "sendmsg to a mapped address", typ: TraceSendto, call: 17, blockingOnly: true},
	{how: "sendmsg through io_uring", typ: TraceSendto, call: 17, blockingOnly: true},
	{how: "32-bit sendmsg", typ: TraceSendto, call: 17, blockingOnly: true},
	{how: "sendto that connects", typ: TraceSendto, allowed: []uint32{TraceSendto, TraceConnect}},
	{how: "sendmsg that connects", typ: TraceSendto, call: 17, allowed: []uint32{TraceConnect}, blockingOnly: true},

	{how: "open", typ: TraceOpen},
	{how: "open through io_uring", typ: TraceOpen, call: 23},
	{how: "32-bit open", typ: TraceOpen, call: 23},
	{how: "create", typ: TraceOpen},
	{how: "create through io_uring", typ: TraceOpen, call: 23},
	{how: "32-bit create", typ: TraceOpen, call: 23},
	{how: "open or create", typ: TraceOpen, uncached: true},
	{how: "open or create through io_uring", typ: TraceOpen, call: 23, uncached: true},
	{how: "32-bit open or create", typ: TraceOpen, call: 23, uncached: true},

	{how: "unlink", typ: TraceUnlink},
	{how: "unlink through io_uring", typ: TraceUnlink, call: 27},
	{how: "removal of a directory through io_uring", typ: TraceUnlink, call: 27},
	{how: "32-bit unlink", typ: TraceUnlink, call: 25},
	{how: "rename", typ: TraceRename},
	{how: "rename through io_uring", typ: TraceRename, call: 27},
	{how: "rename into the directory through io_uring", typ: TraceRename, call: 27},
	{how: "32-bit rename", typ: TraceRename, call: 25},
	{how: "link", typ: TraceRename, call: traceCallLink},
	{how: "link through io_uring", typ: TraceRename, call: traceCallLink},
	{how: "32-bit link", typ: TraceRename, call: traceCallLink},
	{how: "symlink through io_uring", typ: TraceRename, call: traceCallSymlink},
	{how: "32-bit symlink", typ: TraceRename, call: traceCallSymlink},
}

// A call leaves one event, and one kill for each policy that names it, whether the kernel lets it
// through, Kill blocking refuses it or another security module does: as a system call,
// through io_uring and from 32-bit code. refusedCall.uncached says which leave two.
func TestKernelRefusedCalls(t *testing.T) {
	tm, dir, refuse := refusedCallLab(t)
	watched := filepath.Join(dir, "watched") + "/"
	policy := func(id uint32, name string, types ...string) EnforcementPolicy {
		return EnforcementPolicy{ID: id, Name: name, Enabled: true, Action: "kill", EventTypes: types, EnforcementCoverage: "full"}
	}
	files, connects, sends := policy(1, "files", "openat", "unlink", "rename"), policy(2, "connects", "connect"), policy(3, "sends", "sendto")
	files.MatchComm, connects.MatchComm, sends.MatchComm = refusedName, refusedName, refusedName
	files.MatchFilename, connects.MatchDestPort, sends.MatchDestPort = watched, fmt.Sprint(refusedPort), fmt.Sprint(refusedPort)
	policies := []EnforcementPolicy{files, connects, sends}
	blocksOpens := kernelAtLeast(kernelRelease(t), 5, 11)

	// Kill blocking last: some kernels keep the probe for refused sends from then on.
	for _, mode := range []string{"let through", "another module", "Kill blocking"} {
		t.Run(mode, func(t *testing.T) {
			// The files are made anew without a policy that names them.
			if err := tm.ReplacePolicies(nil); err != nil {
				t.Fatal(err)
			}
			checkProbesOnDemand(t, tm, "no policy", nil) // one on its way off comes back late
			blocking := mode == "Kill blocking"
			switchBlocking(t, tm, &blocking)
			refusedCallFiles(t, dir)
			if err := tm.ReplacePolicies(policies); err != nil {
				t.Fatal(err)
			}
			st := tm.Status()
			if blocking != (len(st.LSMPolicyIDs) == len(policies)) || st.Probes != st.ExpectedProbes {
				t.Fatalf("policies in the kernel %v, %d of %d probes, missing %v", st.LSMPolicyIDs, st.Probes, st.ExpectedProbes, st.MissingProbes)
			}
			for _, tc := range refusedCalls {
				refused := blocking && (blocksOpens || !strings.Contains(tc.how, "open")) || mode == "another module"
				want := []uint32{tc.typ}
				if refused && !blocking && tc.blockingOnly {
					want = nil
				} else if !refused && tc.allowed != nil {
					want = tc.allowed
				} else if tc.uncached && tc.call != 0 && mode != "let through" {
					want = []uint32{tc.typ, tc.typ}
				}
				var before func(uint32)
				if mode == "another module" {
					before = refuse
				}
				unmount := func() {}
				if tc.uncached {
					unmount = freshLayers(t, dir, watched+"fresh")
				}
				pid, answer, killed := refusedCallHelper(t, dir, tc.how, before, want != nil)
				unmount()
				if answer == "no such call" {
					t.Logf("%s: not in this kernel", tc.how)
					continue
				}
				if ok := answer == "" || answer == "ok" || answer == "ECONNREFUSED"; ok == refused && answer != "" || !ok && answer != "EPERM" || killed != (want != nil) {
					t.Errorf("%s: answered %q, killed %t", tc.how, answer, killed)
				}
				wantKills := len(slices.Compact(slices.Clone(want))) // a policy for each type
				got, marks, kills := refusedCallEvents(tm, pid, len(want), wantKills)
				unmarked := func(mark string) bool { return mark != tc.mark() }
				if !slices.Equal(got, want) || kills != wantKills || !slices.Equal(want, tc.allowed) && slices.ContainsFunc(marks, unmarked) {
					t.Errorf("%s: events of type %v (%q), want %v (%q), %d kills, want %d", tc.how, got, marks, want, tc.mark(), kills, wantKills)
				}
			}
		})
	}
}

// An unlink and a rename that Kill blocking refuses for a policy with standard coverage leave
// their event through io_uring too. Such a policy does not kill for them.
func TestKernelRefusedCallsOfAStandardPolicy(t *testing.T) {
	tm, dir, _ := refusedCallLab(t)
	refusedCallFiles(t, dir)
	blocking := true
	switchBlocking(t, tm, &blocking)
	if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 1, Name: "files", Enabled: true, Action: "kill", EventTypes: []string{"unlink", "rename"},
		MatchComm: refusedName, MatchFilename: filepath.Join(dir, "watched") + "/"}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range refusedCalls {
		if tc.call != 27 {
			continue
		}
		pid, answer, killed := refusedCallHelper(t, dir, tc.how, nil, false)
		if answer == "no such call" {
			t.Logf("%s: not in this kernel", tc.how)
			continue
		}
		got, marks, kills := refusedCallEvents(tm, pid, 0, 0)
		if answer != "EPERM" || killed || kills != 0 || !slices.Equal(got, []uint32{tc.typ}) || marks[0] != tc.mark() {
			t.Errorf("%s: answered %q, killed %t, %d kills, events of type %v (%q)", tc.how, answer, killed, kills, got, marks)
		}
	}
}

// While a program keeps the kernel from attaching probes and from taking them off, policies
// come and go, the others kill, and in the end the probe is as the last push wants it.
func TestKernelDemandProbesDuringALongGracePeriod(t *testing.T) {
	tm, dir, _ := refusedCallLab(t)
	kill := EnforcementPolicy{ID: 1, Name: "kill", Enabled: true, Action: "kill", EventTypes: []string{"unlink"}, MatchComm: refusedName, MatchFilename: filepath.Join(dir, "watched") + "/"}
	all := acceptPolicy
	all.EventTypes = append(slices.Clone(all.EventTypes), "openat", "unlink", "rename")
	with, without := []EnforcementPolicy{kill, all}, []EnforcementPolicy{kill}
	if err := tm.ReplacePolicies(without); err != nil {
		t.Fatal(err)
	}
	release := holdGracePeriod(t)
	waited := false
	for i, policies := range [][]EnforcementPolicy{with, without, with, without, with} {
		refusedCallFiles(t, dir)
		pushed := make(chan time.Duration, 1)
		go func() {
			start := time.Now()
			if err := tm.ReplacePolicies(policies); err != nil {
				t.Error(err)
			}
			pushed <- time.Since(start)
		}()
		time.Sleep(20 * time.Millisecond) // the push is at work
		start := time.Now()
		_, answer, killed := refusedCallHelper(t, dir, "unlink", nil, true)
		if took := time.Since(start); !killed || took > 2*time.Second {
			t.Errorf("push %d: answered %q, killed %t after %s", i, answer, killed, took)
		}
		took := <-pushed
		if took > demandWait+time.Second {
			t.Errorf("push %d took %s", i, took)
		}
		st := tm.Status()
		waited = waited || len(st.MissingProbes) > 0
		t.Logf("push %d took %s, missing %v", i, took, st.MissingProbes)
	}
	release()
	t.Logf("a probe came later than its push: %t", waited)
	checkProbesOnDemand(t, tm, "after the grace period", demandedProbes(killRoutes{Accept: true, OpenFiles: true, Unlinks: true, Renames: true}))
}

// A policy that is removed and added again at once has its probe when the push returns.
func TestKernelDemandProbesAddedAgainAtOnce(t *testing.T) {
	tm, dir, _ := refusedCallLab(t)
	policies := []EnforcementPolicy{{ID: 1, Name: "files", Enabled: true, Action: "kill", EventTypes: []string{"unlink"}, EnforcementCoverage: "full",
		MatchComm: refusedName, MatchFilename: filepath.Join(dir, "watched") + "/"}}
	if err := tm.ReplacePolicies(policies); err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		refusedCallFiles(t, dir)
		removed := make(chan error, 1)
		go func() { removed <- tm.ReplacePolicies(nil) }()
		for len(tm.ListPolicies()) > 0 {
			time.Sleep(100 * time.Microsecond)
		}
		time.Sleep(time.Duration(i) * 5 * time.Millisecond) // before, during and after the detach
		start := time.Now()
		if err := tm.ReplacePolicies(policies); err != nil {
			t.Fatal(err)
		}
		took, st := time.Since(start), tm.Status()
		if st.Probes != st.ExpectedProbes {
			if took < demandWait {
				t.Errorf("time %d: missing %v after a push of %s", i, st.MissingProbes, took)
			}
			t.Logf("time %d: a slow kernel, missing %v", i, st.MissingProbes)
			tm.demandSettled(nil)
		}
		if _, answer, killed := refusedCallHelper(t, dir, "unlink through io_uring", nil, true); !killed {
			t.Errorf("time %d: answered %q and not killed after a push of %s", i, answer, took)
		}
		if err := <-removed; err != nil {
			t.Error(err)
		}
	}
}

// holdGracePeriod runs a program that keeps every RCU grace period of the kernel open until
// release, for some tens of seconds at most.
func holdGracePeriod(t *testing.T) (release func()) {
	t.Helper()
	prog, ctl := holdProgram(t, cebpf.RawTracepoint, 18000)
	last, giveBack := keepACPUFree(t)
	ended := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // for good: the thread ends with the goroutine
		err := unix.SchedSetaffinity(0, &last)
		if err == nil {
			_, err = prog.Run(nil)
		}
		ended <- err
	}()
	for state := (holdCtl{}); state.Runs == 0; {
		select {
		case err := <-ended:
			t.Fatalf("the program did not run: %v", err)
		default:
		}
		if err := ctl.Lookup(uint32(0), &state); err != nil {
			t.Fatal(err)
		}
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			select {
			case err := <-ended:
				t.Errorf("the program ended early: %v", err)
				return
			default:
			}
			if err := ctl.Put(uint32(0), holdCtl{Runs: 1, Release: 1}); err != nil {
				t.Error(err)
			}
			<-ended
			giveBack()
		})
	}
	t.Cleanup(release)
	return release
}

// keepACPUFree keeps this process and those it starts off the last CPU, for a program that
// gives its CPU to nobody.
func keepACPUFree(t *testing.T) (last unix.CPUSet, giveBack func()) {
	t.Helper()
	n := runtime.NumCPU() - 1
	if n == 0 {
		t.Skip("needs a second CPU")
	}
	var others, all unix.CPUSet
	for cpu := range n {
		others.Set(cpu)
		all.Set(cpu)
	}
	last.Set(n)
	all.Set(n)
	onEveryThread(t, os.Getpid(), &others)
	return last, func() { onEveryThread(t, os.Getpid(), &all) }
}

// onEveryThread lets the threads of the process, and those they start, run on the CPUs.
func onEveryThread(t *testing.T, pid int, cpus *unix.CPUSet) {
	t.Helper()
	for range 2 { // a thread can start another one meanwhile
		threads, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
		if err != nil {
			t.Error(err)
		}
		for _, thread := range threads {
			id, err := strconv.Atoi(thread.Name())
			if err == nil {
				err = unix.SchedSetaffinity(id, cpus)
			}
			if err != nil && !errors.Is(err, unix.ESRCH) {
				t.Error(err)
			}
		}
	}
}

// holdCtl is how a test talks to a holdProgram.
type holdCtl struct {
	Runs    uint32 // the program is at it
	Release uint32 // end now, and at once from here on
	TGID    uint32 // only this process, 0 for whoever runs it
}

// holdProgram is a program of the type that goes on until it is released, or for turns turns:
// 1000 take a second or more.
func holdProgram(t *testing.T, typ cebpf.ProgramType, turns int32) (*cebpf.Program, *cebpf.Map) {
	t.Helper()
	const size = 4 << 20
	var made []*cebpf.Map
	for _, valueSize := range []uint32{12, size} {
		m, err := cebpf.NewMap(&cebpf.MapSpec{Type: cebpf.Array, KeySize: 4, ValueSize: valueSize, MaxEntries: 1})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		made = append(made, m)
	}
	ctl, buffer := made[0], made[1]
	program := asm.Instructions{
		asm.LoadMapValue(asm.R6, ctl.FD(), 0),
		asm.LoadMapValue(asm.R7, buffer.FD(), 0),
		asm.FnGetCurrentPidTgid.Call(),
		asm.RSh.Imm(asm.R0, 32),
		asm.LoadMem(asm.R1, asm.R6, 8, asm.Word),
		asm.JEq.Imm(asm.R1, 0, "hold"),
		asm.JEq.Reg(asm.R1, asm.R0, "hold"),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
		asm.StoreImm(asm.R6, 0, 1, asm.Word).WithSymbol("hold"),
		asm.Mov.Imm(asm.R8, 0),
		asm.LoadMem(asm.R0, asm.R6, 4, asm.Word).WithSymbol("again"),
		asm.JEq.Imm(asm.R0, 0, "go on"), // this way round, or the verifier piles up a branch a turn
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
		asm.Add.Imm(asm.R8, 1).WithSymbol("go on"),
	}
	for range 10 { // copies, since the verifier counts instructions and not their time
		program = append(program, asm.Mov.Reg(asm.R1, asm.R7), asm.Mov.Imm(asm.R2, size), asm.Mov.Reg(asm.R3, asm.R7), asm.FnProbeReadKernel.Call())
	}
	program = append(program, asm.JLT.Imm(asm.R8, turns, "again"), asm.Mov.Imm(asm.R0, 0), asm.Return())
	prog, err := cebpf.NewProgram(&cebpf.ProgramSpec{Type: typ, License: "GPL", Instructions: program})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = prog.Close() })
	return prog, ctl
}

// refusedCallFiles makes the files anew that makeRefusedCall names.
func refusedCallFiles(t *testing.T, dir string) {
	t.Helper()
	watched, outside := filepath.Join(dir, "watched"), filepath.Join(dir, "outside")
	if err := errors.Join(os.RemoveAll(watched), os.RemoveAll(outside), os.MkdirAll(watched+"/directory", 0o700)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"f", "u1", "u2", "u3", "r1", "r2", "r3"} {
		writeFile(t, filepath.Join(watched, name), "", 0o600)
	}
	writeFile(t, filepath.Join(outside, "r"), "", 0o600)
}

// refusedCallLab starts a trace manager for refusedCallHelper. refuse has another security
// module refuse what a process does.
func refusedCallLab(t *testing.T) (tm *TraceManager, dir string, refuse func(pid uint32)) {
	t.Helper()
	killBlockingLab(t)
	tm, dir = openedFileLab(t, TraceManagerConfig{})
	if err := os.Symlink(testBinary(t), filepath.Join(dir, refusedName)); err != nil { // the name of the process
		t.Fatal(err)
	}
	other := otherModule(t)
	return tm, dir, func(pid uint32) { other(pid) }
}

// freshLayers mounts an overlay on a directory, with the files "there" and "other" and with a
// "link" and a "new link" to them. The kernel has not looked up any on this mount.
func freshLayers(t *testing.T, dir, on string) (unmount func()) {
	t.Helper()
	layers, err := os.MkdirTemp(dir, "layers")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, layers+"/lower/there", "", 0o600)
	writeFile(t, layers+"/lower/other", "", 0o600)
	if err := errors.Join(os.Symlink("there", layers+"/lower/link"), os.Symlink("other", layers+"/lower/new link"), os.Mkdir(layers+"/upper", 0o700), os.Mkdir(layers+"/work", 0o700), os.MkdirAll(on, 0o700),
		unix.Mount("overlay", on, "overlay", 0, "lowerdir="+layers+"/lower,upperdir="+layers+"/upper,workdir="+layers+"/work")); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := unix.Unmount(on, unix.MNT_DETACH); err != nil {
			t.Fatal(err)
		}
	}
}

func kernelRelease(t *testing.T) string {
	t.Helper()
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		t.Fatal(err)
	}
	return unix.ByteSliceToString(uts.Release[:])
}

// The probe for refused sends is attached while Kill blocking is on, however often that
// changes. A kernel that attaches such a probe only once keeps it from the first time on.
func TestKernelRefusedSendProbeFollowsKillBlocking(t *testing.T) {
	tm, dir, refuse := refusedCallLab(t)
	if !exitProbesComeBack() && kernelAtLeast(kernelRelease(t), 5, 13) {
		t.Error("this kernel attaches the probe again, and the agent does not find that")
	}
	for i, on := range []bool{false, true, false, true, false, true} {
		switchBlocking(t, tm, &on)
		var want []uint32
		if on || i > 0 && !exitProbesComeBack() {
			want = []uint32{TraceSendto}
		}
		attached := func() bool { return slices.Contains(tm.Status().ProbeNames, "security_socket_sendmsg") }
		for deadline := time.Now().Add(5 * time.Second); attached() != (want != nil) && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		if attached() != (want != nil) {
			t.Errorf("change %d, on %t: probe attached %t, missing %v", i, on, attached(), tm.Status().MissingProbes)
		}
		pid, answer, _ := refusedCallHelper(t, dir, "sendmsg", refuse, false)
		if got, _, _ := refusedCallEvents(tm, pid, 0, 0); answer != "EPERM" || !slices.Equal(got, want) {
			t.Errorf("change %d, on %t: answered %q, events of type %v, want %v", i, on, answer, got, want)
		}
	}
	if err := tm.Stop(); err != nil {
		t.Fatal(err)
	}
	byHost := startKillBlocking(t, os.Getenv("WAFIO_TEST_BPF_DIR"), TraceManagerConfig{LSMDeny: true})
	if st := byHost.Status(); !slices.Contains(st.ProbeNames, "security_socket_sendmsg") {
		t.Errorf("on by the host's own setting: missing %v", st.MissingProbes)
	}
}

// A refused new file with a name that a Kill policy waits for goes to the ring of the kill
// candidates.
func TestKernelRefusedCreateIsACandidate(t *testing.T) {
	dir := t.TempDir()
	coll, _ := attachedTrace(t)
	candidates, err := ringbuf.NewReader(coll.Maps[traceMapPriorityEvents])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = candidates.Close() })
	setTraceCtl(t, coll, traceOpenCtl{Defer: 1 | traceOpenFile})
	if err := errors.Join(coll.Maps[traceMapPriorityNames].Put(traceNameHash("wanted"), uint8(1)),
		coll.Maps[traceMapPriorityCtl].Put(uint32(0), [2]uint32{1, 1})); err != nil {
		t.Fatal(err)
	}
	otherModule(t)(uint32(os.Getpid()))
	path, err := unix.BytePtrFromString(filepath.Join(dir, "wanted"))
	if err != nil {
		t.Fatal(err)
	}
	_, wait, err := uringSubmit(uringRequest{op: uringOpenat, fd: unix.AT_FDCWD, addr: unsafe.Pointer(path), size: 0o600, poll: unix.O_WRONLY | unix.O_CREAT})
	if err == nil {
		err = wait()
	}
	if err != unix.EPERM {
		t.Fatalf("a new file: %v, want EPERM", err)
	}
	if _, _, err := nextOpen(candidates, func(p string) bool { return filepath.Base(p) == "wanted" }); err != nil {
		t.Errorf("no kill candidate: %v", err)
	}
}

// The kernel asks whether an open may create its file before it looks for a name that it has
// not cached. The open of a file that is there leaves an event for each question, of which
// there are two behind a link, and one for the file.
func TestKernelRefusedCreateOfAFileThatIsThere(t *testing.T) {
	coll, events := attachedTrace(t)
	attachOpenedFile(t, coll)
	dir := t.TempDir()
	defer freshLayers(t, dir, dir+"/fresh")()
	refuse := otherModule(t)
	quietThread(t)
	refuse(uint32(os.Getpid()))
	for _, step := range []struct {
		name string
		want []string
	}{
		{"there", []string{"there", "there"}},
		{"there", []string{"there"}}, // cached now
		{"link", []string{"link", "there"}},
		{"new link", []string{"new link", "other", "other"}},
	} {
		path, err := unix.BytePtrFromString(dir + "/fresh/" + step.name)
		if err != nil {
			t.Fatal(err)
		}
		drainEvents(events)
		_, wait, err := uringSubmit(uringRequest{op: uringOpenat, fd: unix.AT_FDCWD, addr: unsafe.Pointer(path), size: 0o600, poll: unix.O_WRONLY | unix.O_CREAT})
		if err == nil {
			err = wait()
		}
		if err != unix.EPERM {
			t.Fatalf("%s: %v, want EPERM", step.name, err)
		}
		var got []string
		for _, e := range processEvents(events, os.Getpid()) {
			if e.EventType == TraceOpen && e.call() == 23 {
				got = append(got, filepath.Base(unix.ByteSliceToString(e.Filename[:])))
			}
		}
		if !slices.Equal(got, step.want) {
			t.Errorf("%s: events of %v, want %v", step.name, got, step.want)
		}
	}
}

// An open leaves its event whatever the thread was refused before: here the creation of the
// file that it opens now.
func TestKernelOpenAfterARefusedCreate(t *testing.T) {
	coll, events := attachedTrace(t)
	attachOpenedFile(t, coll)
	refuse := otherModule(t)
	base := t.TempDir()
	for _, tc := range []struct {
		name   string
		before func(t *testing.T, dir string, by *opener) (*opener, string)
	}{
		{"the same path", func(t *testing.T, dir string, by *opener) (*opener, string) { return by, dir + "/made" }},
		{"the directory has another name", func(t *testing.T, dir string, by *opener) (*opener, string) {
			if err := os.Rename(dir, dir+"-renamed"); err != nil {
				t.Fatal(err)
			}
			return by, dir + "-renamed/made"
		}},
		{"the directory is mounted elsewhere", func(t *testing.T, dir string, by *opener) (*opener, string) {
			on := dir + "-mounted"
			if err := errors.Join(os.Mkdir(on, 0o700), unix.Mount(dir, on, "", unix.MS_BIND, "")); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unix.Unmount(on, unix.MNT_DETACH) })
			return by, on + "/made"
		}},
		{"a later process with the same PID", func(t *testing.T, dir string, by *opener) (*opener, string) {
			if _, err := os.Stat("/proc/sys/kernel/ns_last_pid"); err != nil {
				t.Skip("this kernel has no way to choose the next PID (CONFIG_CHECKPOINT_RESTORE)")
			}
			return by.successor(t), dir + "/made"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp(base, "dir")
			if err != nil {
				t.Fatal(err)
			}
			by := startOpener(t)
			pid := by.cmd.Process.Pid
			allow := refuse(uint32(pid))
			if answer := by.open(t, unix.O_WRONLY|unix.O_CREAT, dir+"/made"); answer != "EPERM" {
				t.Fatalf("a new file: %q, want EPERM", answer)
			}
			allow()
			writeFile(t, dir+"/made", "", 0o600)
			by, path := tc.before(t, dir, by)
			drainEvents(events)
			if answer := by.open(t, unix.O_RDONLY, path); answer != "" {
				t.Fatal(answer)
			}
			var got []string
			for _, e := range processEvents(events, pid) {
				if e.EventType == TraceOpen && e.call() == 23 {
					got = append(got, unix.ByteSliceToString(e.Filename[:]))
				}
			}
			if !slices.Equal(got, []string{path}) {
				t.Errorf("events of %q, want one of %s", got, path)
			}
		})
	}
}

const openerEnv = "WAFIO_TEST_OPENER"

// opener is a process whose first thread makes 32-bit opens.
type opener struct {
	cmd     *exec.Cmd
	in      io.WriteCloser
	answers *bufio.Reader
}

func init() {
	if os.Getenv(openerEnv) == "" {
		return
	}
	runtime.LockOSThread() // init runs in the first thread, whose ID is the PID
	for lines := bufio.NewScanner(os.Stdin); lines.Scan(); {
		how, path, _ := strings.Cut(lines.Text(), " ")
		flags, err := strconv.ParseUint(how, 10, 32)
		if err == nil {
			err = call32(new(testing.T), 5, func(low func([]byte) uint32) []uint32 { return []uint32{low([]byte(path)), uint32(flags), 0o600} })
		}
		var errno unix.Errno
		if errors.As(err, &errno) {
			fmt.Println(unix.ErrnoName(errno))
		} else {
			fmt.Println()
		}
	}
	os.Exit(0)
}

func startOpener(t *testing.T) *opener {
	t.Helper()
	cmd := exec.Command(testBinary(t))
	cmd.Env = append(os.Environ(), openerEnv+"=1")
	in, inErr := cmd.StdinPipe()
	out, outErr := cmd.StdoutPipe()
	if err := errors.Join(inErr, outErr, cmd.Start()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = in.Close(), cmd.Wait() })
	return &opener{cmd: cmd, in: in, answers: bufio.NewReader(out)}
}

// open returns the name of the error, "" for none.
func (o *opener) open(t *testing.T, flags int, path string) string {
	t.Helper()
	if _, err := fmt.Fprintf(o.in, "%d %s\n", flags, path); err != nil {
		t.Fatal(err)
	}
	answer, err := o.answers.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(answer)
}

// successor ends the process and starts another one with its PID.
func (o *opener) successor(t *testing.T) *opener {
	t.Helper()
	pid := o.cmd.Process.Pid
	if err := errors.Join(o.in.Close(), o.cmd.Wait()); err != nil {
		t.Fatal(err)
	}
	for range 100 { // another process can take the number first
		if err := os.WriteFile("/proc/sys/kernel/ns_last_pid", []byte(strconv.Itoa(pid-1)), 0); err != nil {
			t.Fatal(err)
		}
		if next := startOpener(t); next.cmd.Process.Pid == pid {
			return next
		}
	}
	t.Fatalf("no process got the PID %d", pid)
	return nil
}

// refusedCallEvents waits for the events of a process that ended, on calls to files and
// sockets, and returns their types and calls, and how often a policy killed it.
func refusedCallEvents(tm *TraceManager, pid uint32, want, wantKills int) (types []uint32, calls []string, kills int) {
	read := func() {
		types, calls, kills = nil, nil, 0
		for _, e := range tm.FilterRecentEvents("", 0, 5000) {
			if e.PID != pid || !slices.Contains([]uint32{TraceConnect, TraceSendto, TraceOpen, TraceUnlink, TraceRename}, e.EventType) ||
				isFileEventType(e.EventType) && !strings.Contains(e.Filename+e.Args, "/watched/") {
				continue
			}
			call := ""
			if _, mark, ok := strings.Cut(e.Description, " ["); ok {
				call = strings.TrimSuffix(mark, "]")
			}
			types, calls = append(types, e.EventType), append(calls, call)
		}
		for _, e := range tm.GetEnforcementLog(1000) {
			if e.Event.PID == pid && e.Action == "kill" {
				kills++
			}
		}
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && (len(types) < want || kills < wantKills); time.Sleep(5 * time.Millisecond) {
		read()
	}
	time.Sleep(100 * time.Millisecond) // for one too many
	read()
	return types, calls, kills
}

// otherModule stands for a security module that is not the agent's: programs of the test
// that refuse a process what its policies name, until allow.
func otherModule(t *testing.T) (refuse func(pid uint32) (allow func())) {
	t.Helper()
	pids, err := cebpf.NewMap(&cebpf.MapSpec{Type: cebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 256})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pids.Close() })
	for _, hook := range []string{"socket_connect", "socket_sendmsg", "file_open", "path_mknod", "path_unlink", "path_rmdir", "path_rename", "path_link", "path_symlink"} {
		prog, err := cebpf.NewProgram(&cebpf.ProgramSpec{Type: cebpf.LSM, AttachType: cebpf.AttachLSMMac, AttachTo: hook, License: "GPL", Instructions: asm.Instructions{
			asm.FnGetCurrentPidTgid.Call(),
			asm.RSh.Imm(asm.R0, 32),
			asm.StoreMem(asm.RFP, -4, asm.R0, asm.Word),
			asm.LoadMapPtr(asm.R1, pids.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JNE.Imm(asm.R0, 0, "refuse"),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
			asm.Mov.Imm(asm.R0, -int32(unix.EPERM)).WithSymbol("refuse"),
			asm.Return(),
		}})
		if err != nil {
			t.Fatalf("%s: %v", hook, err)
		}
		t.Cleanup(func() { _ = prog.Close() })
		l, err := link.AttachLSM(link.LSMOptions{Program: prog})
		if err != nil {
			t.Fatalf("%s: %v", hook, err)
		}
		t.Cleanup(func() { _ = l.Close() })
	}
	return func(pid uint32) func() {
		if err := pids.Put(pid, uint32(1)); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := pids.Delete(pid); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// refusedCallHelper has a process make the call, and says what the kernel answered, "" when
// the kill came first, and whether it was killed.
func refusedCallHelper(t *testing.T, dir, how string, before func(pid uint32), dies bool) (pid uint32, answer string, killed bool) {
	t.Helper()
	cmd := exec.Command(filepath.Join(dir, refusedName), "-test.run=^TestRefusedCallHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), refusedHelperEnv+"="+how+"|"+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid = uint32(cmd.Process.Pid)
	if before != nil {
		before(pid)
	}
	if _, err := io.WriteString(stdin, "x"); err != nil {
		t.Fatal(err)
	}
	patience := time.Second
	if dies {
		patience = 10 * time.Second
	}
	late := time.AfterFunc(patience, func() { _ = stdin.Close() })
	err = cmd.Wait()
	late.Stop()
	_, answer, _ = strings.Cut(out.String(), "answer: ")
	answer, _, _ = strings.Cut(answer, "\n")
	return pid, answer, killedBySIGKILL(err)
}

// TestRefusedCallHelper is the process of the test above.
func TestRefusedCallHelper(t *testing.T) {
	how, dir, ok := strings.Cut(os.Getenv(refusedHelperEnv), "|")
	if !ok {
		t.Skip("runs as the child of TestKernelRefusedCalls")
	}
	quietThread(t)
	if _, err := os.Stdin.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	err := makeRefusedCall(t, how, dir)
	var errno unix.Errno
	switch {
	case errors.Is(err, unix.EINVAL), errors.Is(err, errNoSuchCall):
		fmt.Println("answer: no such call")
		return
	case errors.As(err, &errno):
		fmt.Println("answer: " + unix.ErrnoName(errno))
	default:
		fmt.Println("answer: ok")
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

var errNoSuchCall = errors.New("this kernel has no such call")

func makeRefusedCall(t *testing.T, how, dir string) error {
	socket := func(family, kind, proto int) int {
		fd, err := unix.Socket(family, kind|unix.SOCK_CLOEXEC, proto)
		if err != nil {
			t.Fatal(err)
		}
		return fd
	}
	const port = refusedPort<<8&0xff00 | refusedPort>>8
	sa := &unix.RawSockaddrInet4{Family: unix.AF_INET, Port: port, Addr: [4]byte{127, 0, 0, 1}}
	sa6 := &unix.RawSockaddrInet6{Family: unix.AF_INET6, Port: port, Addr: [16]byte{15: 1}}
	mapped := &unix.RawSockaddrInet6{Family: unix.AF_INET6, Port: port, Addr: [16]byte{10: 0xff, 11: 0xff, 12: 127, 15: 1}}
	to, to6 := &unix.SockaddrInet4{Port: refusedPort, Addr: sa.Addr}, &unix.SockaddrInet6{Port: refusedPort, Addr: sa6.Addr}
	tcp := func() int { return socket(unix.AF_INET, unix.SOCK_STREAM, 0) }
	udp := func() int { return socket(unix.AF_INET, unix.SOCK_DGRAM, 0) }
	connect := func(worker bool, fd int, addr unsafe.Pointer, size uint64) error {
		return uringCall(uringConnect, worker, fd, addr, size)
	}
	payload := []byte{1}
	iov := &unix.Iovec{Base: &payload[0], Len: 1}
	message := &struct {
		hdr unix.Msghdr
		len uint64
	}{hdr: unix.Msghdr{Iov: iov, Iovlen: 1, Name: (*byte)(unsafe.Pointer(sa)), Namelen: unix.SizeofSockaddrInet4}}

	in := func(name string) string { return filepath.Join(dir, "watched", name) }
	str := func(s string) unsafe.Pointer {
		p, err := unix.BytePtrFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		return unsafe.Pointer(p)
	}
	ptr := func(p unsafe.Pointer) uint64 { return uint64(uintptr(p)) }
	cwd := unix.AT_FDCWD
	uring := func(r uringRequest) error {
		_, wait, err := uringSubmit(r)
		if err != nil {
			return err
		}
		return wait()
	}
	out := func(name string) string { return filepath.Join(dir, "outside", name) }
	creates := unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL

	switch how {
	case "connect":
		return unix.Connect(tcp(), to)
	case "connect of UDP":
		return unix.Connect(udp(), to)
	case "connect through io_uring", "connect in a worker of io_uring":
		return connect(strings.Contains(how, "worker"), tcp(), unsafe.Pointer(sa), unix.SizeofSockaddrInet4)
	case "connect of MPTCP through io_uring":
		const mptcp = 262 // IPPROTO_MPTCP
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, mptcp)
		if err != nil {
			return errNoSuchCall
		}
		err = connect(false, fd, unsafe.Pointer(sa), unix.SizeofSockaddrInet4)
		if err == unix.ECONNABORTED {
			// Not a refusal of a security module, which is EPERM. io_uring asks a second time
			// when the peer has answered. Linux 5.15 answers that with ECONNABORTED on MPTCP
			// and leaves what the peer said in the socket.
			if answer, sockErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR); sockErr == nil && answer != 0 {
				return unix.Errno(answer)
			}
		}
		return err
	case "connect of UDP through io_uring":
		return connect(false, udp(), unsafe.Pointer(sa), unix.SizeofSockaddrInet4)
	case "connect over IPv6 through io_uring":
		return connect(false, socket(unix.AF_INET6, unix.SOCK_STREAM, 0), unsafe.Pointer(sa6), unix.SizeofSockaddrInet6)
	case "connect to a mapped address through io_uring":
		return connect(false, socket(unix.AF_INET6, unix.SOCK_STREAM, 0), unsafe.Pointer(mapped), unix.SizeofSockaddrInet6)
	case "32-bit connect", "32-bit connect of UDP":
		fd := tcp()
		if strings.HasSuffix(how, "UDP") {
			fd = udp()
		}
		return call32(t, 362, func(low func([]byte) uint32) []uint32 {
			return []uint32{uint32(fd), low(unsafe.Slice((*byte)(unsafe.Pointer(sa)), unix.SizeofSockaddrInet4)), unix.SizeofSockaddrInet4}
		})

	case "sendto":
		return unix.Sendto(udp(), payload, 0, to)
	case "sendmsg":
		return unix.Sendmsg(udp(), payload, nil, to, 0)
	case "sendmmsg":
		if _, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(udp()), uintptr(unsafe.Pointer(message)), 1, 0, 0, 0); errno != 0 {
			return errno
		}
		return nil
	case "sendmsg over IPv6":
		return unix.Sendmsg(socket(unix.AF_INET6, unix.SOCK_DGRAM, 0), payload, nil, to6, 0)
	case "sendmsg to a mapped address":
		return unix.Sendmsg(socket(unix.AF_INET6, unix.SOCK_DGRAM, 0), payload, nil, &unix.SockaddrInet6{Port: refusedPort, Addr: mapped.Addr}, 0)
	case "sendmsg through io_uring":
		return uring(uringRequest{op: uringSendmsg, fd: udp(), addr: unsafe.Pointer(&message.hdr), size: 1})
	case "32-bit sendmsg":
		fd := udp()
		return call32(t, 370, func(low func([]byte) uint32) []uint32 {
			words := func(v ...uint32) (b []byte) {
				for _, w := range v {
					b = binary.LittleEndian.AppendUint32(b, w)
				}
				return b
			}
			name := low(unsafe.Slice((*byte)(unsafe.Pointer(sa)), unix.SizeofSockaddrInet4))
			return []uint32{uint32(fd), low(words(name, unix.SizeofSockaddrInet4, low(words(low(payload), 1)), 1, 0, 0, 0)), 0}
		})
	case "sendto that connects":
		return unix.Sendto(tcp(), payload, unix.MSG_FASTOPEN, to)
	case "sendmsg that connects":
		return unix.Sendmsg(tcp(), payload, nil, to, unix.MSG_FASTOPEN)

	case "open":
		_, err := unix.Open(in("f"), unix.O_RDONLY, 0)
		return err
	case "open through io_uring":
		return uring(uringRequest{op: uringOpenat, fd: cwd, addr: str(in("f"))})
	case "32-bit open":
		return call32(t, 5, func(low func([]byte) uint32) []uint32 { return []uint32{low([]byte(in("f")))} })
	case "create":
		_, err := unix.Open(in("new"), creates, 0o600)
		return err
	case "create through io_uring":
		return uring(uringRequest{op: uringOpenat, fd: cwd, addr: str(in("new-uring")), size: 0o600, poll: uint32(creates)})
	case "open or create":
		_, err := unix.Open(in("fresh/there"), unix.O_WRONLY|unix.O_CREAT, 0o600)
		return err
	case "open or create through io_uring":
		return uring(uringRequest{op: uringOpenat, fd: cwd, addr: str(in("fresh/there")), size: 0o600, poll: unix.O_WRONLY | unix.O_CREAT})
	case "32-bit open or create":
		return call32(t, 5, func(low func([]byte) uint32) []uint32 {
			return []uint32{low([]byte(in("fresh/there"))), unix.O_WRONLY | unix.O_CREAT, 0o600}
		})
	case "32-bit create":
		return call32(t, 5, func(low func([]byte) uint32) []uint32 {
			return []uint32{low([]byte(in("new-32"))), uint32(creates), 0o600}
		})

	case "unlink":
		return unix.Unlink(in("u1"))
	case "unlink through io_uring", "removal of a directory through io_uring":
		r := uringRequest{op: uringUnlinkat, fd: cwd, addr: str(in("u2"))}
		if strings.HasPrefix(how, "removal") {
			r.addr, r.poll = str(in("directory")), unix.AT_REMOVEDIR
		}
		return uring(r)
	case "32-bit unlink", "32-bit rename", "32-bit link", "32-bit symlink":
		var number uint32
		var old, name string
		switch how {
		case "32-bit unlink":
			number, old = 10, in("u3")
		case "32-bit rename":
			number, old, name = 38, in("r3"), out("r3")
		case "32-bit link":
			number, old, name = 9, in("f"), out("link3")
		case "32-bit symlink":
			number, old, name = 83, "/etc/hosts", in("symlink3")
		}
		return call32(t, number, func(low func([]byte) uint32) []uint32 { return []uint32{low([]byte(old)), low([]byte(name))} })
	case "rename":
		return unix.Rename(in("r1"), out("r1"))
	case "rename through io_uring":
		return uring(uringRequest{op: uringRenameat, fd: cwd, addr: str(in("r2")), off: ptr(str(out("r2"))), size: uint32(int32(cwd))})
	case "rename into the directory through io_uring":
		return uring(uringRequest{op: uringRenameat, fd: cwd, addr: str(out("r")), off: ptr(str(in("onto"))), size: uint32(int32(cwd))})
	case "link":
		return unix.Link(in("f"), out("link1"))
	case "link through io_uring":
		return uring(uringRequest{op: uringLinkat, fd: cwd, addr: str(in("f")), off: ptr(str(out("link2"))), size: uint32(int32(cwd))})
	case "symlink through io_uring":
		return uring(uringRequest{op: uringSymlinkat, fd: cwd, addr: str("/etc/hosts"), off: ptr(str(in("symlink2")))})
	}
	t.Fatalf("no such way: %s", how)
	return nil
}

// call32 makes a 32-bit system call. args gets the function that puts bytes, with a zero
// behind them, below 4 GiB and returns where.
func call32(t *testing.T, number uint32, args func(low func([]byte) uint32) []uint32) error {
	result := new(int32)
	machineCode(t, func(page uint32) []byte {
		code := make([]byte, 256)
		call := int80(number, args(func(b []byte) uint32 {
			at := page + uint32(len(code))
			code = append(append(code, b...), make([]byte, 8-len(b)%8)...)
			return at
		})...)
		// movabs [result],eax
		call = binary.LittleEndian.AppendUint64(append(call, 0xa3), uint64(uintptr(unsafe.Pointer(result))))
		copy(code, aroundInt80(call))
		return code
	})()
	if *result < 0 {
		return unix.Errno(-*result)
	}
	return nil
}

func kernelHas(t *testing.T, function string) bool {
	t.Helper()
	table, err := os.Open("/proc/kallsyms")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = table.Close() }()
	functions, err := kernelFunctions(table, []string{function})
	if err != nil {
		t.Fatal(err)
	}
	return functions[function]
}
