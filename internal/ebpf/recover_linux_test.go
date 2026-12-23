//go:build linux

package ebpf

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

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
