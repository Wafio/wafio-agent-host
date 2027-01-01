//go:build linux

package ebpf

import (
	"context"
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// steppedClock returns a function that sets the wall clock of the machine to
// step from where it would be, and sets it back when the test ends.
func steppedClock(t *testing.T) func(step time.Duration) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getenv("WAFIO_EBPF_VM_SCENARIOS") != "1" {
		t.Skip("sets the clock of the machine: set WAFIO_EBPF_VM_SCENARIOS=1 as root inside a disposable VM")
	}
	start := time.Now()
	set := func(step time.Duration) {
		t.Helper()
		tv := unix.NsecToTimeval(start.Round(0).Add(time.Since(start) + step).UnixNano())
		if err := unix.Settimeofday(&tv); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { set(0) })
	return set
}

// The wall clock is stepped while the agent runs: a new entry of a short time
// drops at once, ends on time and is listed with the present clock.
func TestKernelJailAndBlockAfterAClockStep(t *testing.T) {
	c := packetTestCollection(t)
	setClock := steppedClock(t)
	m := &Manager{jailMap: c.Maps[mapJail], block4Map: c.Maps[mapBlock4], block6Map: c.Maps[mapBlock6],
		portPolicyMap: c.Maps[mapPortPolicy]}
	putPacketMap(t, c, "wafio_config", uint32(0), GlobalConfig{Enabled: 1})
	putPacketMap(t, c, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1})
	const source, ttl = "192.0.2.10", 2 * time.Second
	listed := func(name string, at *time.Time) {
		t.Helper()
		if at == nil {
			t.Errorf("%s: listed without an end", name)
		} else if left := time.Until(*at); left <= 0 || left > ttl+2*time.Second {
			t.Errorf("%s: listed as ending %v from now", name, left)
		}
	}
	entries := []struct {
		name string
		add  func() error
		list func()
	}{
		{"jail", func() error { return m.AddToJail(source, ttl) }, func() {
			t.Helper()
			got, _, err := m.listJailLocked(10)
			if err != nil || len(got) != 1 {
				t.Errorf("jail list: %+v, %v", got, err)
				return
			}
			listed("jail", got[0].ExpiresAt)
		}},
		{"blocklist", func() error { return m.AddToBlocklist(source, ttl) }, func() {
			t.Helper()
			got, err := m.ListBlocklist(10)
			if err != nil || len(got) != 1 {
				t.Errorf("blocklist: %+v, %v", got, err)
				return
			}
			listed("blocklist", got[0].ExpiresAt)
		}},
		// A deadline given as a wall-clock time, in whole seconds.
		{"port rule", func() error {
			return m.AddPortPolicy(PortPolicyAPI{Port: 443, Proto: "tcp", Direction: "ingress", Action: "drop",
				ExpiresAt: time.Now().Add(ttl + time.Second).Format(time.RFC3339)})
		}, func() {}},
	}
	for _, step := range []time.Duration{-time.Hour, time.Hour} {
		setClock(step)
		for _, e := range entries {
			if err := e.add(); err != nil {
				t.Fatalf("%s: %v", e.name, err)
			}
			if ret := runPacket(t, c, tcpPacket(443)); ret != 1 {
				t.Errorf("clock moved by %v, %s: verdict %d at once, want drop", step, e.name, ret)
			}
			e.list()
			time.Sleep(ttl + 1500*time.Millisecond)
			if ret := runPacket(t, c, tcpPacket(443)); ret != 2 {
				t.Errorf("clock moved by %v, %s: verdict %d after its end, want pass", step, e.name, ret)
			}
			_ = m.jailMap.Delete(IPKeyFromIP([]byte{192, 0, 2, 10}))
			_ = m.RemoveFromBlocklist(source)
			_ = m.RemovePortPolicy(443, "tcp", "ingress")
		}
	}
}

// An event read after a step of the wall clock has the time of the present clock.
func TestKernelTraceTimeAfterAClockStep(t *testing.T) {
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" {
		t.Skip("set WAFIO_TEST_BPF_DIR to compiled objects")
	}
	setClock := steppedClock(t)
	tm := NewTraceManager(TraceManagerConfig{ObjectPath: filepath.Join(dir, "wafio_trace.o")}, log.New(io.Discard, "", 0))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := tm.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tm.Stop() }()
	if err := tm.UpdateConfig(TraceConfigAPI{Enabled: true, EventTypes: []string{"openat"}, MinSeverity: "info"}); err != nil {
		t.Fatal(err)
	}
	setClock(-time.Hour)
	mark := filepath.Join(t.TempDir(), "mark")
	cursor := tm.RecentTraceEnd()
	if err := os.WriteFile(mark, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		events, next, _ := tm.RecentTraceSince(cursor, 1000)
		cursor = next
		for _, evt := range events {
			if evt.Filename == mark {
				if off := time.Since(time.Unix(0, evt.TimestampNs)); off < -10*time.Second || off > 10*time.Second {
					t.Errorf("the event is %v from the wall clock", off)
				}
				return
			}
		}
	}
	t.Fatal("no event for the open")
}
