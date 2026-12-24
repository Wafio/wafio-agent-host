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
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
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
	for _, needed := range []bool{false, true, false} {
		err := d.need(needed)
		s := TraceStatus{MissingProbes: map[string]string{}}
		d.report(&s)
		if (err != nil) != needed || (s.MissingProbes["security_socket_sendmsg"] == "rejected at load") != needed || (s.ExpectedProbes == 1) != needed {
			t.Errorf("needed %t: %v, %+v", needed, err, s)
		}
	}
}

// A probe that is needed again before it was taken off stays.
func TestDemandProbeNeededAgainStays(t *testing.T) {
	l := &countedLink{}
	d := &demandProbe{link: l, needed: true}
	d.release()
	if l.closed != 0 || d.link == nil {
		t.Error("taken off while it is needed")
	}
	d.needed = false
	d.release()
	if l.closed != 1 || d.link != nil {
		t.Errorf("closed %d times when nothing needs it", l.closed)
	}
}

// slowLink is one that the kernel takes a while to detach.
type slowLink struct {
	link.Link
	closing, detached chan struct{}
}

func (l *slowLink) Close() error {
	close(l.closing)
	<-l.detached
	return nil
}

// A policy that needs a probe while the kernel takes it off does not wait for that: the
// probe is attached again when it is off.
func TestDemandProbeNeededWhileItIsTakenOff(t *testing.T) {
	l := &slowLink{closing: make(chan struct{}), detached: make(chan struct{})}
	d := &demandProbe{link: l, progs: map[string]*cebpf.Program{}, missing: "attached again"} // it has no program
	released := make(chan struct{})
	go func() {
		defer close(released)
		d.release()
	}()
	<-l.closing
	answered := make(chan error)
	go func() { answered <- d.need(true) }()
	select {
	case err := <-answered:
		if err != nil {
			t.Errorf("attached while the kernel takes it off: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the policy waits for the detach")
	}
	var st TraceStatus
	if d.report(&st); st.Probes != 1 || st.ExpectedProbes != 1 {
		t.Errorf("until it is off: %d of %d probes", st.Probes, st.ExpectedProbes)
	}
	close(l.detached)
	<-released
	if d.err == nil || d.err.Error() != "attached again" {
		t.Errorf("after the detach: %v, want another attach", d.err)
	}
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
		if st.Probes != st.ExpectedProbes {
			t.Errorf("%d of %d probes, missing %v", st.Probes, st.ExpectedProbes, st.MissingProbes)
		}
		var got []string
		for _, p := range traceProbes {
			if p.onDemand != nil && slices.Contains(st.ProbeNames, p.label()) && !keeps(p.label()) {
				got = append(got, p.label())
			}
		}
		if slices.Equal(got, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("%s: probes %v, want %v", when, got, want)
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
	const tests = "^(TestBPFObjectsPassVerifier|TestBPFLSMObjectLoads|TestKernelAttachFunction|TestKernelAcceptProbeFollowsThePolicies|TestKernelDemandProbesFollowThePolicies|TestKernelRefusedSendProbeFollowsKillBlocking)$"
	cmd := exec.Command(testBinary(t), "-test.run="+tests, "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), unitCapabilitiesEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestKernelDemandProbesFollowThePolicies") {
		t.Errorf("%v\n%s", err, out)
	}
}
