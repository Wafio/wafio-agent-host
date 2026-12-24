//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// A kernel booted without BPF-LSM still has its hook functions. One built without it
// does not, and no boot parameter helps.
func TestPlanKernelLSM(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	without, with := write("lsm", "lockdown,capability,yama\n"), write("lsm-bpf", "lockdown,bpf\n")
	has := write("has", "0000000000000000 T security_file_open\n0000000000000000 T "+lsmHookFunction+"\n")
	lacks := write("lacks", "0000000000000000 T security_file_open\n")
	empty := write("empty", "")
	gone := filepath.Join(dir, "gone")
	for _, tc := range []struct{ list, symbols, state, idle string }{
		{without, has, LSMStateKernelLacksBPF, LSMStateKernelLacksBPF},
		{without, lacks, LSMStateKernelUnsupported, LSMStateKernelUnsupported},
		{without, gone, LSMStateKernelLacksBPF, LSMStateKernelLacksBPF},
		{without, empty, LSMStateKernelLacksBPF, LSMStateKernelLacksBPF},
		{with, lacks, LSMStateActive, LSMStateOff},
		{gone, lacks, LSMStateUnverified, LSMStateOff},
	} {
		if p := planKernelLSM(tc.list, tc.symbols); p.State != tc.state || p.idle() != tc.idle {
			t.Errorf("%s, %s: state %s, idle %s, want %s, %s", filepath.Base(tc.list), filepath.Base(tc.symbols), p.State, p.idle(), tc.state, tc.idle)
		}
	}
}

// What the switch makes of lsm_state when no object loads: every push that says "on"
// tries again, the host's own setting only when it comes into force.
func TestSetKillBlockingWithoutAnObject(t *testing.T) {
	dir := t.TempDir()
	object := filepath.Join(dir, lsmObjectName)
	if err := os.WriteFile(object, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	loads, was := 0, loadLSMObject
	t.Cleanup(func() { loadLSMObject = was })
	loadLSMObject = func(string, *cebpf.Map, *cebpf.Map, func(string, ...any)) (*lsmMaps, error) {
		loads++
		return nil, errors.New("refused")
	}
	// started is a manager as Start leaves it on a kernel that runs BPF-LSM.
	started := func(deny, hostOff bool) *TraceManager {
		tm := NewTraceManager(TraceManagerConfig{ObjectPath: filepath.Join(dir, "wafio_trace.o"), LSMDeny: deny, LSMHostOff: hostOff}, log.New(io.Discard, "", 0))
		tm.coll, tm.running = &cebpf.Collection{}, true
		tm.lsmPlan = lsmPlan{Attach: true, State: LSMStateActive}
		tm.lsmState = tm.lsmPlan.idle()
		if deny {
			tm.attachLSM()
		}
		return tm
	}
	on, off := true, false
	type step struct {
		choice *bool
		state  string
		loads  int
	}
	for name, tc := range map[string]struct {
		deny, hostOff bool
		steps         []step
	}{
		"not set": {steps: []step{{nil, LSMStateOff, 0}, {&on, LSMStateFailed, 1}, {&on, LSMStateFailed, 2}, {&off, LSMStateOff, 2}, {nil, LSMStateOff, 2}}},
		"set on":  {deny: true, steps: []step{{nil, LSMStateFailed, 1}, {&on, LSMStateFailed, 2}, {&off, LSMStateOff, 2}, {nil, LSMStateFailed, 3}}},
		"set off": {hostOff: true, steps: []step{{nil, LSMStateOff, 0}, {&on, LSMStateOff, 0}, {&off, LSMStateOff, 0}}},
	} {
		loads = 0
		tm := started(tc.deny, tc.hostOff)
		for i, s := range tc.steps {
			tm.SetKillBlocking(s.choice)
			if got := tm.Status().LSMState; got != s.state || loads != s.loads {
				t.Errorf("%s, step %d: lsm_state %s after %d loads, want %s after %d", name, i, got, loads, s.state, s.loads)
			}
		}
	}

	tm := started(false, false)
	if err := os.Remove(object); err != nil {
		t.Fatal(err)
	}
	tm.SetKillBlocking(&on)
	if got := tm.Status().LSMState; got != LSMStateMissing {
		t.Errorf("without the object: lsm_state %s", got)
	}
	tm.lsmPlan = lsmPlan{State: LSMStateKernelUnsupported}
	for _, choice := range []*bool{&on, &off} {
		tm.SetKillBlocking(choice)
		if got := tm.Status().LSMState; got != LSMStateKernelUnsupported {
			t.Errorf("kernel without BPF-LSM, choice %t: lsm_state %s", *choice, got)
		}
	}
}

// The status names the Kill policies the kernel tables can hold, with blocking off too.
func TestStatusNamesTheKillBlockingCandidates(t *testing.T) {
	tm := NewTraceManager(TraceManagerConfig{LSMHostOff: true}, log.New(io.Discard, "", 0))
	tm.policyEngine.SetKillCandidateRouting(tm.writeKillRoutes)
	kill := func(id uint32, filename, action string, enabled bool) EnforcementPolicy {
		return EnforcementPolicy{ID: id, Name: "p", Enabled: enabled, Action: action, EventTypes: []string{"openat"}, MatchFilename: filename}
	}
	if err := tm.ReplacePolicies([]EnforcementPolicy{kill(1, "/srv/a/key", "kill", true), kill(2, "a/key", "kill", true),
		kill(3, "/srv/a/key", "alert", true), kill(4, "/srv/a/key", "kill", false), kill(5, "/srv/b/key", "kill", true)}); err != nil {
		t.Fatal(err)
	}
	if s := tm.Status(); !slices.Equal(s.LSMCandidateIDs, []uint32{1, 5}) || len(s.LSMPolicyIDs) != 0 || !s.LSMHostOff {
		t.Errorf("lsm_candidate_ids %v, lsm_policy_ids %v, lsm_host_off %t", s.LSMCandidateIDs, s.LSMPolicyIDs, s.LSMHostOff)
	}
}

// killBlockingLab skips unless the test runs where it may enforce, and returns the
// objects directory.
func killBlockingLab(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" || os.Geteuid() != 0 || os.Getenv("WAFIO_EBPF_VM_SCENARIOS") != "1" {
		t.Skip("enforces Kill policies: set WAFIO_EBPF_VM_SCENARIOS=1 as root inside a disposable VM, with WAFIO_TEST_BPF_DIR")
	}
	if data, err := os.ReadFile(kernelLSMListPath); err != nil || !slices.Contains(parseKernelLSMList(string(data)), "bpf") {
		t.Skipf("bpf is not in the kernel's LSM list (%q, %v): boot with lsm=...,bpf", data, err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	return dir
}

// startKillBlocking starts a trace manager on the objects in dir.
func startKillBlocking(t *testing.T, dir string, cfg TraceManagerConfig) *TraceManager {
	t.Helper()
	cfg.ObjectPath = filepath.Join(dir, "wafio_trace.o")
	tm := NewTraceManager(cfg, log.New(io.Discard, "", 0))
	ctx, cancel := context.WithCancel(context.Background())
	if err := tm.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = tm.ReplacePolicies(nil)
		cancel()
		_ = tm.Stop()
	})
	if err := tm.UpdateConfig(TraceConfigAPI{Enabled: true, EventTypes: []string{"openat", "execve", "unlink"}, MinSeverity: "info", FilterSelf: true}); err != nil {
		t.Fatal(err)
	}
	return tm
}

// switchProgram is a copy of the test binary under the name the Kill policies name.
func switchProgram(t *testing.T) string {
	t.Helper()
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "lsm-switch")
	if err := os.WriteFile(bin, self, 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// switchPolicy kills the switch program for unlinking path. Unlink, because its LSM
// program loads on every kernel.
func switchPolicy(id uint32, path string) EnforcementPolicy {
	return EnforcementPolicy{ID: id, Name: "lsm switch", Enabled: true, Action: "kill", EventTypes: []string{"unlink"},
		MatchComm: "lsm-switch", MatchCommMode: CommMatchExact, MatchFilename: path}
}

// switchCommand runs ops (TestLSMHelper) in bin.
func switchCommand(bin, ops string) *exec.Cmd {
	cmd := exec.Command(bin, "-test.run=^TestLSMHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), lsmHelperEnv+"="+ops)
	cmd.Stdin = strings.NewReader("go\n")
	return cmd
}

func killedBySIGKILL(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return false
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGKILL
}

// breakPolicy has the switch program unlink victim. The process must be killed, whatever
// the switch says; refused is whether the unlink was refused too. took runs from just
// before the unlink to the death, without the start of the process.
func breakPolicy(t *testing.T, bin, victim string) (refused bool, took time.Duration) {
	t.Helper()
	if err := os.WriteFile(victim, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := switchCommand(bin, "sleep 0s\nunlink "+victim+"\nsleep 20s")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil {
		t.Fatalf("the process did not start: %q, %v", line, err)
	}
	begun := time.Now()
	if err := cmd.Wait(); !killedBySIGKILL(err) {
		t.Fatalf("the process that broke the policy was not killed: %v", err)
	}
	took = time.Since(begun)
	_, err = os.Stat(victim)
	return err == nil, took
}

// checkBlocking compares the status, and what happens to a process that breaks the
// policy on victim.
func checkBlocking(t *testing.T, tm *TraceManager, when, bin, victim, state string, ids []uint32) {
	t.Helper()
	before := tm.Status()
	if before.LSMState != state || !slices.Equal(before.LSMPolicyIDs, ids) {
		t.Errorf("%s: lsm_state %s, lsm_policy_ids %v, want %s, %v", when, before.LSMState, before.LSMPolicyIDs, state, ids)
	}
	refused, _ := breakPolicy(t, bin, victim)
	// While the object is attached it refuses a process that already has its SIGKILL, so a
	// kill that wins the race to the hook is no denial by a policy.
	if len(ids) == 0 && refused && tm.Status().LSMDeniedKilled > before.LSMDeniedKilled {
		return
	}
	if refused != (len(ids) > 0) {
		t.Errorf("%s: unlink refused %t, want %t", when, refused, !refused)
	}
}

// offWhileDetaching switches blocking off and has processes break the policy while the
// detach still runs: they are killed, and none is refused.
func offWhileDetaching(t *testing.T, tm *TraceManager, bin, victim string) {
	t.Helper()
	// Started before the detach: a process forked during one holds the links, and its
	// exec then waits for the kernel to free them.
	var waiting []*exec.Cmd
	var release []io.WriteCloser
	for range 20 {
		cmd := switchCommand(bin, "unlink "+victim+"\nsleep 20s")
		cmd.Stdin = nil
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waiting, release = append(waiting, cmd), append(release, stdin)
	}
	time.Sleep(time.Second)
	off, switched := false, make(chan struct{})
	go func() { tm.SetKillBlocking(&off); close(switched) }()
	if !waitFor(time.Minute, func() bool { return tm.lsm.Load() == nil }) {
		t.Fatal("off never detached")
	}
	time.Sleep(10 * time.Millisecond)
	during, refused := 0, 0
	for i, cmd := range waiting {
		if err := os.WriteFile(victim, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(release[i], "go\n"); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); !killedBySIGKILL(err) {
			t.Fatalf("the process that broke the policy was not killed: %v", err)
		}
		if _, err := os.Stat(victim); err == nil {
			refused++
		}
		select {
		case <-switched:
		default:
			during++
		}
	}
	<-switched
	t.Logf("%d processes broke the policy during the detach", during)
	if during == 0 || refused > 0 {
		t.Errorf("after off: %d unlinks refused, %d ran during the detach", refused, during)
	}
}

// Kill blocking goes on and off while the agent runs, also while the policies change and
// a program breaks one in a loop: every process is killed, and refused only while on.
func TestKernelKillBlockingSwitch(t *testing.T) {
	tm := startKillBlocking(t, killBlockingLab(t), TraceManagerConfig{})
	bin, tmp := switchProgram(t), t.TempDir()
	victim, second := filepath.Join(tmp, "victim"), filepath.Join(tmp, "second")
	one := []EnforcementPolicy{switchPolicy(1, victim)}
	both := []EnforcementPolicy{switchPolicy(1, victim), switchPolicy(2, second)}
	if err := tm.ReplacePolicies(one); err != nil {
		t.Fatal(err)
	}
	on, off := true, false
	checkBlocking(t, tm, "nobody chose", bin, victim, LSMStateOff, nil)
	tm.SetKillBlocking(&on)
	checkBlocking(t, tm, "on", bin, victim, LSMStateActive, []uint32{1})
	if s := tm.Status(); s.LSMDenied+s.LSMDeniedKilled == 0 {
		t.Error("on: no denial counted")
	}
	offWhileDetaching(t, tm, bin, victim)
	checkBlocking(t, tm, "off", bin, victim, LSMStateOff, nil)
	if s := tm.Status(); s.LSMDenied != 0 || !slices.Equal(s.LSMCandidateIDs, []uint32{1}) {
		t.Errorf("off: lsm_denied %d, lsm_candidate_ids %v", s.LSMDenied, s.LSMCandidateIDs)
	}

	// The policies change while the object loads: the tables get the new ones.
	load := loadLSMObject
	t.Cleanup(func() { loadLSMObject = load })
	loadLSMObject = func(path string, protected, config *cebpf.Map, logf func(string, ...any)) (*lsmMaps, error) {
		changed := make(chan error)
		go func() { changed <- tm.ReplacePolicies(both) }()
		if err := <-changed; err != nil {
			t.Error(err)
		}
		return load(path, protected, config, logf)
	}
	tm.SetKillBlocking(&on)
	loadLSMObject = load
	checkBlocking(t, tm, "changed during the load", bin, second, LSMStateActive, []uint32{1, 2})
	tm.SetKillBlocking(nil)
	checkBlocking(t, tm, "nobody chose again", bin, victim, LSMStateOff, nil)

	done := make(chan struct{})
	var wg sync.WaitGroup
	until := func(pause time.Duration, step func(i int)) {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				case <-time.After(pause):
					step(i)
				}
			}
		})
	}
	// The pauses leave the tables in force for part of the time: each change of the
	// policies turns matching off while it writes.
	var switches [2]time.Duration // the slowest "on" and "off"
	until(200*time.Millisecond, func(i int) {
		choice, start := i%2 == 0, time.Now()
		tm.SetKillBlocking(&choice)
		switches[i%2] = max(switches[i%2], time.Since(start))
	})
	until(60*time.Millisecond, func(i int) {
		if err := tm.ReplacePolicies([][]EnforcementPolicy{one, both}[i%2]); err != nil {
			t.Error(err)
		}
	})
	until(time.Millisecond, func(int) { _ = tm.Status() })
	refused, allowed, slowest := 0, 0, time.Duration(0)
	for start := time.Now(); (time.Since(start) < 15*time.Second || refused == 0 || allowed == 0) && time.Since(start) < time.Minute; {
		blocked, took := breakPolicy(t, bin, victim)
		slowest = max(slowest, took)
		if blocked {
			refused++
		} else {
			allowed++
		}
	}
	close(done)
	stopped := make(chan struct{})
	go func() { wg.Wait(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(30 * time.Second):
		t.Fatal("the switch, a policy change or a status read never returned")
	}
	t.Logf("in the loop: %d refused, %d not; slowest kill %v, on %v, off %v", refused, allowed, slowest, switches[0], switches[1])
	// Catches a kill held behind the policy engine's lock by an attach or a detach.
	if slowest > time.Second {
		t.Errorf("a kill took %v", slowest)
	}
	if refused == 0 || allowed == 0 {
		t.Errorf("the switch never changed under the loop: %d refused, %d not", refused, allowed)
	}
	if err := tm.ReplacePolicies(one); err != nil {
		t.Fatal(err)
	}
	tm.SetKillBlocking(&off)
	checkBlocking(t, tm, "off after the loop", bin, victim, LSMStateOff, nil)
	tm.SetKillBlocking(&on)
	checkBlocking(t, tm, "on after the loop", bin, victim, LSMStateActive, []uint32{1})
}

// copyObject copies the object name from dir into to.
func copyObject(t *testing.T, dir, to, name string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(to, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Each way "on" can fail leaves nothing refused, the kill working, and a status that
// says so; the next push that says "on" tries again.
func TestKernelKillBlockingFailures(t *testing.T) {
	dir, objs := killBlockingLab(t), t.TempDir()
	copyObject(t, dir, objs, "wafio_trace.o")
	// A frozen slot map takes no write from the agent.
	freeze, load := false, loadLSMObject
	t.Cleanup(func() { loadLSMObject = load })
	loadLSMObject = func(path string, protected, config *cebpf.Map, logf func(string, ...any)) (*lsmMaps, error) {
		l, err := load(path, protected, config, logf)
		if err == nil && freeze {
			err = l.slots.Freeze()
		}
		return l, err
	}
	tm := startKillBlocking(t, objs, TraceManagerConfig{})
	bin, tmp := switchProgram(t), t.TempDir()
	victim := filepath.Join(tmp, "victim")
	if err := tm.ReplacePolicies([]EnforcementPolicy{switchPolicy(1, victim)}); err != nil {
		t.Fatal(err)
	}
	on := true
	tm.SetKillBlocking(&on)
	checkBlocking(t, tm, "object missing", bin, victim, LSMStateMissing, nil)
	if err := os.WriteFile(filepath.Join(objs, lsmObjectName), []byte("not an object"), 0o600); err != nil {
		t.Fatal(err)
	}
	tm.SetKillBlocking(&on)
	checkBlocking(t, tm, "load refused", bin, victim, LSMStateFailed, nil)
	copyObject(t, dir, objs, lsmObjectName)
	freeze = true
	tm.SetKillBlocking(&on)
	checkBlocking(t, tm, "first table write refused", bin, victim, LSMStateFailed, nil)
	if tm.lsm.Load() != nil {
		t.Error("first table write refused: the object stays attached")
	}
	freeze = false
	tm.SetKillBlocking(&on)
	checkBlocking(t, tm, "tried again", bin, victim, LSMStateActive, []uint32{1})
	if err := tm.lsm.Load().slots.Freeze(); err != nil {
		t.Fatal(err)
	}
	if err := tm.ReplacePolicies([]EnforcementPolicy{switchPolicy(1, victim), switchPolicy(2, filepath.Join(tmp, "second"))}); err != nil {
		t.Fatal(err)
	}
	checkBlocking(t, tm, "later table write refused", bin, victim, LSMStateActive, nil)
	if err := tm.Stop(); err != nil {
		t.Fatal(err)
	}

	// The host's own setting, at start.
	freeze = true
	tm = startKillBlocking(t, objs, TraceManagerConfig{LSMDeny: true})
	if err := tm.ReplacePolicies([]EnforcementPolicy{switchPolicy(1, victim)}); err != nil {
		t.Fatal(err)
	}
	checkBlocking(t, tm, "first table write refused at start", bin, victim, LSMStateFailed, nil)
}

// A chain that waits for its last step when blocking goes off still kills when it
// completes, and its last step is not refused.
func TestKernelKillBlockingOffWithAnArmedChain(t *testing.T) {
	tm := startKillBlocking(t, killBlockingLab(t), TraceManagerConfig{})
	on, off := true, false
	tm.SetKillBlocking(&on)
	bin, tmp := switchProgram(t), t.TempDir()
	mark1, mark2, last := filepath.Join(tmp, "mark1"), filepath.Join(tmp, "mark2"), filepath.Join(tmp, "last-step")
	for path, body := range map[string]string{mark1: "x", mark2: "x", last: "#!/bin/sh\nexec sleep 20\n"} {
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tm.SetCorrelationRules([]*tracefilter.CorrelationRule{{
		ID: "switch", Name: "Switch_Chain", Entity: tracefilter.CorrelateByProcess, MaxSpan: time.Minute, Action: tracefilter.CorrelationActionKill,
		Stages: []tracefilter.CorrelationStage{
			{Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "openat"}, {Field: "filename", Op: "eq", Value: mark1}}},
			{Within: time.Minute, Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "openat"}, {Field: "filename", Op: "eq", Value: mark2}}},
			{Within: time.Minute, Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "execve"}}},
		},
	}})
	var out bytes.Buffer
	cmd := switchCommand(bin, "open "+mark1+"\nopen "+mark2+"\nsleep 5s\nexecself "+last)
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if !waitFor(4*time.Second, func() bool { return tm.Status().CorrelationArms > 0 }) {
		t.Fatal("the last step was never armed")
	}
	tm.SetKillBlocking(&off)
	if err := cmd.Wait(); !killedBySIGKILL(err) || strings.Contains(out.String(), "EPERM") {
		t.Errorf("after off: %v, %s; want the last step to run and the chain to kill", err, out.String())
	}
	if s := tm.Status(); s.CorrelationKills == 0 {
		t.Errorf("correlation_kills = %d", s.CorrelationKills)
	}
}

const switchAgentEnv = "WAFIO_TEST_LSM_SWITCH_AGENT"

// TestLSMSwitchAgent is the agent of TestKernelKillBlockingEndsWithTheAgent, not a test
// of its own.
func TestLSMSwitchAgent(t *testing.T) {
	victim := os.Getenv(switchAgentEnv)
	if victim == "" {
		t.Skip("runs as the child of TestKernelKillBlockingEndsWithTheAgent")
	}
	tm := startKillBlocking(t, killBlockingLab(t), TraceManagerConfig{})
	if err := tm.ReplacePolicies([]EnforcementPolicy{switchPolicy(1, victim)}); err != nil {
		t.Fatal(err)
	}
	on := true
	tm.SetKillBlocking(&on)
	_, _ = os.Stdout.WriteString("agent " + tm.Status().LSMState + "\n")
	time.Sleep(time.Minute) // until the parent kills this process
}

// Nothing stays refused when the agent dies without a word.
func TestKernelKillBlockingEndsWithTheAgent(t *testing.T) {
	killBlockingLab(t)
	bin, victim := switchProgram(t), filepath.Join(t.TempDir(), "victim")
	agent := exec.Command(testBinary(t), "-test.run=^TestLSMSwitchAgent$", "-test.count=1")
	agent.Env = append(os.Environ(), switchAgentEnv+"="+victim)
	stdout, err := agent.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Process.Kill(); _ = agent.Wait() })
	lines, ready := bufio.NewScanner(stdout), ""
	for ready == "" && lines.Scan() {
		ready, _ = strings.CutPrefix(lines.Text(), "agent ")
	}
	if ready != LSMStateActive {
		t.Fatalf("the agent reports lsm_state %q", ready)
	}
	if refused, _ := breakPolicy(t, bin, victim); !refused {
		t.Fatal("the agent does not block")
	}
	if err := agent.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = agent.Wait()
	// The kernel drops the programs with the agent's descriptors, 5.10 from a work queue.
	if !waitFor(5*time.Second, func() bool {
		if err := os.WriteFile(victim, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		err := switchCommand(bin, "unlink "+victim).Run()
		_, gone := os.Stat(victim)
		return err == nil && errors.Is(gone, os.ErrNotExist)
	}) {
		t.Error("the unlink is still refused after the agent died")
	}
}
