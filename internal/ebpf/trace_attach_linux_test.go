//go:build linux && amd64

package ebpf

import (
	"errors"
	"io"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// A raw message leaves one event through each program that takes the place of a refused
// probe on raw_sendmsg.
func TestKernelRawSendInstead(t *testing.T) {
	coll, events := enabledTrace(t)
	i := slices.IndexFunc(traceProbes, func(p traceProbe) bool { return p.name == "raw_sendmsg" })
	probe := traceProbes[i]
	programs := maps.Clone(coll.Programs)
	delete(programs, probe.funcName) // as if refused
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	to := &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	for _, instead := range probe.instead {
		alone := probe
		alone.instead = []string{instead}
		l, err := attachFunction(alone, programs)
		if err != nil && programs[instead].Type() == cebpf.Kprobe && features.HaveBPFLinkKprobeMulti() != nil {
			t.Logf("%s: %v", instead, err)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		checkCall(t, events, tracedCall{name: instead, typ: TraceSendto, call: 17, do: func() {
			_ = unix.Sendmsg(fd, []byte{8, 0, 0xf7, 0xff, 0, 0, 0, 0}, nil, to, 0)
		}})
		_ = l.Close()
	}
}

type countedLink struct {
	link.Link
	closed int
}

func (l *countedLink) Close() error {
	l.closed++
	return nil
}

func TestCloseLinksTakesTheDemandProbeOff(t *testing.T) {
	started, demanded := &countedLink{}, &countedLink{}
	d := &demandProbe{link: demanded, progs: map[string]*cebpf.Program{}}
	tm := &TraceManager{links: []link.Link{started}, demand: []*demandProbe{d}}
	tm.closeLinks()
	if started.closed != 1 || demanded.closed != 1 || d.progs != nil {
		t.Errorf("closed %d and %d times, programs %v", started.closed, demanded.closed, d.progs)
	}
}

// A probe on demand whose program the kernel rejected is missing only while it is needed.
func TestDemandProbeWithoutItsProgram(t *testing.T) {
	d := &demandProbe{probe: traceProbe{funcName: "trace_refused_send", name: "security_socket_sendmsg"}, progs: map[string]*cebpf.Program{}, missing: "rejected at load"}
	tm := &TraceManager{demand: []*demandProbe{d}}
	for _, needed := range []bool{false, true, false} {
		d.need(needed)
		tm.demandSettled(nil)
		s := TraceStatus{MissingProbes: map[string]string{}}
		d.report(&s)
		if (s.MissingProbes["security_socket_sendmsg"] == "rejected at load") != needed || (s.ExpectedProbes == 1) != needed {
			t.Errorf("needed %t: %+v", needed, s)
		}
	}
}

// slowKernel takes until goOn is closed to attach a probe or to take it off.
type slowKernel struct {
	t        *testing.T
	begun    chan struct{} // gets a value when it begins one of these
	goOn     chan struct{}
	busy     atomic.Int32
	attached atomic.Int32
	attaches atomic.Int32
}

func (k *slowKernel) change(by int32) {
	if k.busy.Add(1) != 1 {
		k.t.Error("two changes of one probe at once")
	}
	select {
	case k.begun <- struct{}{}:
	default:
	}
	<-k.goOn
	k.attached.Add(by)
	k.busy.Add(-1)
}

func (k *slowKernel) awaitBegin() {
	k.t.Helper()
	select {
	case <-k.begun:
	case <-time.After(10 * time.Second):
		k.t.Fatal("the kernel was not asked")
	}
}

func (k *slowKernel) attach(traceProbe, map[string]*cebpf.Program) (link.Link, error) {
	k.attaches.Add(1)
	k.change(1)
	return &slowLink{k: k}, nil
}

type slowLink struct {
	link.Link
	k *slowKernel
}

func (l *slowLink) Close() error {
	l.k.change(-1)
	return nil
}

// slowDemand is a trace manager with the policy engine at work and one probe on demand, the
// one for accept(), which a slow kernel attaches.
func slowDemand(t *testing.T) (*TraceManager, *demandProbe, *slowKernel) {
	k := &slowKernel{t: t, begun: make(chan struct{}, 1), goOn: make(chan struct{})}
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	i := slices.IndexFunc(tm.demand, func(d *demandProbe) bool { return d.probe.name == "inet_csk_accept" })
	d := tm.demand[i]
	tm.demand = tm.demand[i : i+1]
	d.attach, d.progs = k.attach, map[string]*cebpf.Program{d.probe.funcName: new(cebpf.Program)}
	tm.probesAbsent = len(traceProbes) // the status counts d alone
	tm.policyEngine.SetKillCandidateRouting(tm.writeKillRoutes)
	tm.demandSettled(nil)
	return tm, d, k
}

// inTime fails when f waits for what the test does later.
func inTime(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s waits for the kernel", what)
	}
}

var acceptPolicy = EnforcementPolicy{ID: 2, Name: "accept", Enabled: true, Action: "alert", EventTypes: []string{TraceEventTypes[TraceAccept].Name}, EnforcementCoverage: "full"}

// While the kernel attaches a probe, the other policies kill, the push goes on after a while
// and the status says what is missing.
func TestKillsGoOnWhileAProbeIsAttached(t *testing.T) {
	tm, d, k := slowDemand(t)
	kill := EnforcementPolicy{ID: 1, Name: "kill", Enabled: true, Action: "kill", EventTypes: []string{"unlink"}, MatchFilename: "/srv/watched/"}
	pushed := make(chan error, 1)
	go func() { pushed <- tm.ReplacePolicies([]EnforcementPolicy{kill, acceptPolicy}) }()
	k.awaitBegin()
	inTime(t, "a kill", func() {
		if _, id := tm.policyEngine.Evaluate(TraceEvent{EventName: "unlink", Filename: "/srv/watched/f"}); id != 1 {
			t.Errorf("matched policy %d", id)
		}
	})
	inTime(t, "the push", func() {
		if err := <-pushed; err != nil {
			t.Error(err)
		}
	})
	inTime(t, "the status", func() {
		if st := tm.Status(); st.Probes != 0 || st.ExpectedProbes != 1 || st.MissingProbes[d.probe.label()] != "the kernel is still attaching it" {
			t.Errorf("%d of %d probes, missing %v", st.Probes, st.ExpectedProbes, st.MissingProbes)
		}
	})
	close(k.goOn)
	tm.demandSettled(nil)
	if st := tm.Status(); st.Probes != 1 || st.ExpectedProbes != 1 || k.attached.Load() != 1 {
		t.Errorf("%d of %d probes, missing %v, attached %d times", st.Probes, st.ExpectedProbes, st.MissingProbes, k.attached.Load())
	}
}

// The last wish holds, however often it changed while the kernel was at work.
func TestDemandProbeFollowsTheLastWish(t *testing.T) {
	for _, first := range []bool{true, false} { // the kernel is attaching it, or taking it off
		for _, last := range []bool{true, false} {
			tm, d, k := slowDemand(t)
			if !first {
				d.link = &slowLink{k: k}
				k.attached.Store(1)
			}
			d.need(first)
			k.awaitBegin()
			var wishes sync.WaitGroup
			for i := range 8 {
				wishes.Go(func() {
					for j := range 50 {
						d.need((i+j)%2 == 0)
						d.report(&TraceStatus{MissingProbes: map[string]string{}})
					}
				})
			}
			inTime(t, "a wish", wishes.Wait)
			d.need(last)
			close(k.goOn)
			for i := range 50 { // and while it goes on
				d.need(i%2 == 0)
			}
			d.need(last)
			tm.demandSettled(nil)
			if attached, missing := d.state(); (k.attached.Load() == 1) != last || k.attached.Load() > 1 || attached != last || missing != "" {
				t.Errorf("first %t, last %t: attached %d times, reported %t, missing %q", first, last, k.attached.Load(), attached, missing)
			}
		}
	}
}

// What the kernel attaches after the stop is taken off again, and does not stand for the
// probe of the next run.
func TestStopTakesOffAProbeThatComesLate(t *testing.T) {
	for _, again := range []bool{false, true} {
		tm, d, k := slowDemand(t)
		d.need(true)
		k.awaitBegin()
		inTime(t, "the stop", tm.closeLinks)
		want := int32(0)
		if again {
			want = 1
			tm.readyDemandProbe(d.probe, &cebpf.Collection{Programs: map[string]*cebpf.Program{d.probe.funcName: new(cebpf.Program)}}, "")
			d.need(true)
		}
		close(k.goOn)
		tm.demandSettled(nil)
		if attached, _ := d.state(); attached != again || k.attached.Load() != want || k.attaches.Load() != 1+want {
			t.Errorf("started again %t: attached %d of %d times, reported %t", again, k.attached.Load(), k.attaches.Load(), attached)
		}
	}
}

// The status follows the policies in force, also when the kernel refuses a probe after the
// push that wanted it, when the policy comes back and when the kernel takes the probe later.
func TestStatusAfterALateAttachFailure(t *testing.T) {
	tm, d, k := slowDemand(t)
	var takes atomic.Bool
	d.attach = func(traceProbe, map[string]*cebpf.Program) (link.Link, error) {
		k.change(0)
		if takes.Load() {
			return &countedLink{}, nil
		}
		return nil, errors.New("refused")
	}
	status := func(when string, probes, expected int, missing string) {
		t.Helper()
		tm.demandSettled(nil)
		if st := tm.Status(); st.Probes != probes || st.ExpectedProbes != expected || st.MissingProbes[d.probe.label()] != missing {
			t.Errorf("%s: %d of %d probes, missing %v", when, st.Probes, st.ExpectedProbes, st.MissingProbes)
		}
	}
	push := func(policies ...EnforcementPolicy) {
		t.Helper()
		if err := tm.policyEngine.ReplacePolicies(policies); err != nil {
			t.Fatal(err)
		}
	}
	push(acceptPolicy)
	k.awaitBegin()
	push()
	close(k.goOn)
	status("the policy went before the refusal", 0, 0, "")
	push(acceptPolicy)
	status("the policy is back", 0, 1, "refused")
	takes.Store(true)
	push(acceptPolicy)
	status("the kernel takes the probe", 1, 1, "")
	push()
	status("the policy went", 0, 0, "")
}

// checkProbesOnDemand waits until these probes on demand are attached and no other. It
// leaves out one that this kernel, once it is attached, keeps.
func checkProbesOnDemand(t *testing.T, tm *TraceManager, when string, want []string) {
	t.Helper()
	keeps := func(label string) bool {
		return !exitProbesComeBack() && (label == "security_path_mknod" || label == "security_socket_sendmsg")
	}
	want = slices.DeleteFunc(slices.Clone(want), keeps)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		st := tm.Status()
		var got []string
		for _, p := range traceProbes {
			if p.onDemand != nil && slices.Contains(st.ProbeNames, p.label()) && !keeps(p.label()) {
				got = append(got, p.label())
			}
		}
		if slices.Equal(got, want) && st.Probes == st.ExpectedProbes {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("%s: probes %v, want %v; %d of %d, missing %v", when, got, want, st.Probes, st.ExpectedProbes, st.MissingProbes)
			return
		}
	}
}

// Each probe on demand is attached while a policy needs it, however often that changes.
func TestKernelDemandProbesFollowThePolicies(t *testing.T) {
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" || os.Geteuid() != 0 {
		t.Skip("needs root and WAFIO_TEST_BPF_DIR")
	}
	tm := NewTraceManager(TraceManagerConfig{ObjectPath: filepath.Join(dir, "wafio_trace.o")}, log.New(io.Discard, "", 0))
	if err := tm.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tm.Stop() })
	for range 2 {
		for _, step := range demandSteps {
			if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 1, Name: step.name, Enabled: true, Action: "alert", EventTypes: step.types, EnforcementCoverage: step.coverage}}); err != nil {
				t.Fatal(err)
			}
			checkProbesOnDemand(t, tm, step.name, step.want)
		}
	}
}

// A probe that the kernel attaches after the stop still has its program, goes off again and
// comes back with the next run.
func TestKernelDemandProbesThatComeAfterTheStop(t *testing.T) {
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" || os.Geteuid() != 0 {
		t.Skip("needs root and WAFIO_TEST_BPF_DIR")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	tm := NewTraceManager(TraceManagerConfig{ObjectPath: filepath.Join(dir, "wafio_trace.o")}, log.New(io.Discard, "", 0))
	goOn, late := make(chan struct{}), make(chan error, 1)
	for _, d := range tm.demand {
		if d.probe.name == "inet_csk_accept" {
			d.attach = func(p traceProbe, progs map[string]*cebpf.Program) (link.Link, error) {
				<-goOn
				l, err := attachProbe(p, progs)
				select {
				case late <- err:
				default:
				}
				return l, err
			}
		}
	}
	if err := errors.Join(tm.Start(t.Context()), tm.ReplacePolicies([]EnforcementPolicy{acceptPolicy}), tm.Stop()); err != nil {
		t.Fatal(err)
	}
	close(goOn)
	if err := <-late; err != nil {
		t.Errorf("attached after the stop: %v", err)
	}
	tm.demandSettled(nil)
	if st := tm.Status(); slices.Contains(st.ProbeNames, "inet_csk_accept") {
		t.Error("attached after the stop")
	}
	if err := tm.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tm.Stop() })
	checkProbesOnDemand(t, tm, "started again", []string{"inet_csk_accept"})
}

// unitCapabilities are all the shipped unit gives the agent.
var unitCapabilities = map[string]uintptr{
	"CAP_BPF": unix.CAP_BPF, "CAP_NET_ADMIN": unix.CAP_NET_ADMIN, "CAP_SYS_ADMIN": unix.CAP_SYS_ADMIN,
	"CAP_PERFMON": unix.CAP_PERFMON, "CAP_KILL": unix.CAP_KILL, "CAP_SYS_RESOURCE": unix.CAP_SYS_RESOURCE,
	"CAP_SYS_PTRACE": unix.CAP_SYS_PTRACE,
}

func TestUnitCapabilitiesAreTheUnits(t *testing.T) {
	unit, err := os.ReadFile(filepath.Join("..", "..", "deploy", "systemd", "wafio-host-agent.service"))
	if err != nil {
		t.Fatal(err)
	}
	want := slices.Sorted(maps.Keys(unitCapabilities))
	for _, key := range []string{"AmbientCapabilities", "CapabilityBoundingSet"} {
		line := regexp.MustCompile("(?m)^" + key + "=(.*)$").FindStringSubmatch(string(unit))
		if line == nil {
			t.Fatalf("the unit has no %s", key)
		}
		if got := slices.Sorted(slices.Values(strings.Fields(line[1]))); !slices.Equal(got, want) {
			t.Errorf("%s is %v, the kernel tests use %v", key, got, want)
		}
	}
}

const unitCapabilitiesEnv = "WAFIO_TEST_UNIT_CAPABILITIES"

// A test binary started with unitCapabilitiesEnv runs its tests with the capabilities of
// the unit.
func init() {
	if os.Getenv(unitCapabilitiesEnv) == "" {
		return
	}
	runtime.LockOSThread() // the bounding set of the thread that execs
	keep := slices.Collect(maps.Values(unitCapabilities))
	for c := uintptr(0); ; c++ {
		if slices.Contains(keep, c) {
			continue
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0); errors.Is(err, unix.EINVAL) {
			break // past the last capability
		} else if err != nil {
			panic(err)
		}
	}
	if err := os.Unsetenv(unitCapabilitiesEnv); err != nil {
		panic(err)
	}
	panic(unix.Exec("/proc/self/exe", os.Args, os.Environ()))
}

// The objects load and every probe attaches with the capabilities of the unit.
func TestKernelUnitCapabilities(t *testing.T) {
	if os.Getenv("WAFIO_TEST_BPF_DIR") == "" || os.Geteuid() != 0 {
		t.Skip("needs root and WAFIO_TEST_BPF_DIR")
	}
	const tests = "^(TestBPFObjectsPassVerifier|TestBPFLSMObjectLoads|TestKernelAttachFunction|TestKernelAcceptProbeFollowsThePolicies|TestKernelDemandProbesFollowThePolicies|TestKernelRefusedSendProbeFollowsKillBlocking|TestKernelOwnProcMount)$"
	cmd := exec.Command(testBinary(t), "-test.run="+tests, "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), unitCapabilitiesEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestKernelDemandProbesFollowThePolicies") ||
		!strings.Contains(string(out), "--- PASS: TestKernelOwnProcMount") {
		t.Errorf("%v\n%s", err, out)
	}
}

// The status names each call that a probe on many functions is without.
func TestMissingCallsAreInTheStatus(t *testing.T) {
	tm := NewTraceManager(TraceManagerConfig{}, log.New(io.Discard, "", 0))
	tm.probeFailures = map[string]string{}
	probe := traceProbe{funcName: "trace_ia32_sys_call"}
	if err := tm.noteMissingCalls(probe, kprobes{}, missingCalls{"32-bit chmod": "gone"}); err != nil {
		t.Error(err)
	}
	if got := tm.Status().MissingProbes; !maps.Equal(got, map[string]string{"32-bit chmod": "gone"}) {
		t.Errorf("missing %v", got)
	}
	err := missingCalls{"32-bit chown": "gone"}
	if got := tm.noteMissingCalls(probe, nil, err); got == nil {
		t.Error("no probe attached, and no error")
	}
}
