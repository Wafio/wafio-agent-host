//go:build linux && amd64

package ebpf

import (
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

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
	tm := &TraceManager{links: []link.Link{started}}
	tm.acceptProbe.link, tm.acceptProbe.progs = demanded, map[string]*cebpf.Program{}
	tm.closeLinks()
	if started.closed != 1 || demanded.closed != 1 || tm.acceptProbe.progs != nil {
		t.Errorf("closed %d and %d times, programs %v", started.closed, demanded.closed, tm.acceptProbe.progs)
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
	const tests = "^(TestBPFObjectsPassVerifier|TestBPFLSMObjectLoads|TestKernelAttachFunction|TestKernelAcceptProbeFollowsThePolicies)$"
	cmd := exec.Command(testBinary(t), "-test.run="+tests, "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), unitCapabilitiesEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestKernelAcceptProbeFollowsThePolicies") {
		t.Errorf("%v\n%s", err, out)
	}
}
