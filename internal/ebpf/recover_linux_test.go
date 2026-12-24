//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestLastingStartError(t *testing.T) {
	for err, lasting := range map[error]bool{
		objectError{unix.EACCES}: true,
		unix.EOPNOTSUPP:          true,
		unix.ERANGE:              true,
		unix.EINVAL:              true,
		objectError{unix.ENOMEM}: false,
		unix.EBUSY:               false,
		unix.EPERM:               false,
	} {
		if got := LastingStartError(fmt.Errorf("attach: %w", err)); got != lasting {
			t.Errorf("%v: lasting %t, want %t", err, got, lasting)
		}
	}
}

func unstartedManager(t *testing.T) *Manager {
	t.Helper()
	return NewManager(ManagerConfig{PinPath: filepath.Join(t.TempDir(), "pins")}, nil)
}

// Under -race: a stop takes the maps away while the metrics are asked for.
func TestReadMetricsBesideAStop(t *testing.T) {
	m := unstartedManager(t)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for range 100 {
			m.mu.Lock()
			m.cleanup()
			m.mu.Unlock()
		}
	}()
	for range 100 {
		_, _ = m.ReadMetrics() // no map: an error, which is not the point
	}
	<-stopped
}

// What was read from the maps goes with them.
func TestCleanupDropsTheSamples(t *testing.T) {
	m := unstartedManager(t)
	m.lastMetrics, m.prevMetricsAt = &Metrics{RxPackets: 1}, time.Now()
	m.capAt = time.Now()
	m.mu.Lock()
	m.cleanup()
	m.mu.Unlock()
	if m.lastMetrics != nil || !m.prevMetricsAt.IsZero() || !m.capAt.IsZero() {
		t.Fatalf("samples of the maps that are gone: %+v %v %v", m.lastMetrics, m.prevMetricsAt, m.capAt)
	}
}

// The check that puts XDP back reads the SSH listeners as they are then.
func TestPolicyInForceIsCheckedAgainstFreshSSHPorts(t *testing.T) {
	sshdPortsCache.mu.Lock()
	sshdPortsCache.at = time.Now()
	sshdPortsCache.mu.Unlock()
	t.Cleanup(ForgetSSHPorts)
	_ = unstartedManager(t).checkPolicyInForce() // no maps: only the cache matters
	sshdPortsCache.mu.Lock()
	defer sshdPortsCache.mu.Unlock()
	if !sshdPortsCache.at.IsZero() {
		t.Fatal("checked against ports read earlier")
	}
}

// An attach that fails because its interface went away is not one that the next
// try would repeat.
func TestAFailedAttachOnAReplacedInterfaceIsNotLasting(t *testing.T) {
	lo, err := linkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	m := unstartedManager(t)
	m.cfg.Interface, m.ifIndex = "lo", lo.Index
	if got := m.orReplaced(unix.EINVAL); got != error(unix.EINVAL) {
		t.Fatalf("refused by the interface that is there: %v", got)
	}
	m.ifIndex = lo.Index + 1<<20 // made again since
	if got := m.orReplaced(unix.EINVAL); !errors.Is(got, ErrInterfaceReplaced) || LastingStartError(got) {
		t.Fatalf("made again: %v", got)
	}
}

// The same with the attach calls themselves: the interface is made again after
// the objects were loaded for it.
func TestKernelAttachToAReplacedInterface(t *testing.T) {
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" || os.Geteuid() != 0 {
		t.Skip("needs root and WAFIO_TEST_BPF_DIR")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread() // for good: the thread stays in the namespace
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	add := func() (netlink.Link, int) {
		t.Helper()
		l := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "wrr0"}, PeerName: "wrr1"}
		if err := netlink.LinkAdd(l); err != nil {
			t.Fatal(err)
		}
		attrs, err := linkByName("wrr0")
		if err != nil {
			t.Fatal(err)
		}
		return l, attrs.Index
	}
	first, index := add()
	m := NewManager(ManagerConfig{
		Interface: "wrr0", PinPath: "/sys/fs/bpf/wafio-replaced-test", XDPMode: XDPModeAuto,
		XDPObjectPath: filepath.Join(dir, "wafio_xdp.o"), TCObjectPath: filepath.Join(dir, "wafio_tc.o"),
	}, nil)
	m.ifIndex, m.ifName = index, "wrr0"
	t.Cleanup(func() {
		m.cleanup()
		_ = os.RemoveAll(m.cfg.PinPath)
	})
	if err := errors.Join(m.makePinDir(), m.loadXDP(), m.loadTC()); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(first); err != nil {
		t.Fatal(err)
	}
	add()
	for name, attach := range map[string]func() error{"XDP": m.attachXDP, "TC": func() error { return m.attachTC() }} {
		if err := attach(); !errors.Is(err, ErrInterfaceReplaced) || LastingStartError(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
