package agent

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// keeperRun drives a firewallKeeper on a clock that only its waits move. Each
// step runs before one try and sets what it finds; after the last step the run
// ends.
type keeperRun struct {
	k       firewallKeeper
	clock   time.Time
	steps   []func()
	pauses  []time.Duration
	downs   []string
	starts  int
	stops   int
	repairs int

	refused  error // preflight
	startErr error
	repair   error
	restored []string
	stamp    string
	logs     strings.Builder
}

func newKeeperRun(t *testing.T) *keeperRun {
	t.Helper()
	r := &keeperRun{clock: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), stamp: "1"}
	log.SetOutput(&r.logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	r.k = firewallKeeper{
		preflight: func() error { return r.refused },
		start:     func(context.Context) error { r.starts++; return r.startErr },
		files:     func() string { return r.stamp },
		lost: func() ([]string, error) {
			switch {
			case errors.Is(r.repair, wafebpf.ErrInterfaceReplaced):
				return nil, r.repair
			case r.repair != nil || len(r.restored) > 0:
				return []string{wafebpf.HookXDP}, nil
			}
			return nil, nil
		},
		repair: func(context.Context) ([]string, error) { r.repairs++; return r.restored, r.repair },
		stop:   func() { r.stops++ },
		down: func(reason string, next time.Time) {
			if reason != "" && !next.After(r.clock) {
				t.Fatalf("next try %v is not after %v", next, r.clock)
			}
			r.downs = append(r.downs, reason)
		},
		now: func() time.Time { return r.clock },
		wait: func(_ context.Context, d time.Duration) bool {
			if len(r.steps) == 0 {
				return false
			}
			r.clock = r.clock.Add(d)
			r.pauses = append(r.pauses, d)
			r.steps[0]()
			r.steps = r.steps[1:]
			return true
		},
	}
	return r
}

func (r *keeperRun) run(failed error, steps ...func()) {
	r.steps = steps
	r.k.run(context.Background(), failed)
}

func repeat(n int, step func()) []func() { return slices.Repeat([]func(){step}, n) }

func seconds(d ...int) (out []time.Duration) {
	for _, s := range d {
		out = append(out, time.Duration(s)*time.Second)
	}
	return out
}

func TestFirewallKeeperTriesAgainUntilTheStartWorks(t *testing.T) {
	r := newKeeperRun(t)
	gone := errors.New(`interface "wan0": no such network interface`)
	r.refused, r.startErr = gone, gone
	steps := repeat(6, func() {})
	steps = append(steps, func() { r.refused, r.startErr = nil, nil }, func() {})
	r.run(gone, steps...)

	if want := seconds(5, 10, 20, 40, 60, 60, 60, 5); !slices.Equal(r.pauses, want) {
		t.Fatalf("pauses %v, want %v", r.pauses, want)
	}
	// What the check without a load refuses is not loaded.
	if r.starts != 1 {
		t.Fatalf("%d starts, want 1", r.starts)
	}
	if got := r.downs[len(r.downs)-1]; got != "" {
		t.Fatalf("the status still says %q", got)
	}
	if n := strings.Count(r.logs.String(), "no such network interface"); n != 1 {
		t.Fatalf("the reason is logged %d times, want once:\n%s", n, r.logs.String())
	}
}

func TestFirewallKeeperLogsEachReasonOnceAnHour(t *testing.T) {
	r := newKeeperRun(t)
	first, second := errors.New("first reason"), errors.New("second reason")
	r.refused, r.startErr = first, first
	steps := repeat(3, func() {})
	steps = append(steps, func() { r.refused, r.startErr = second, second })
	steps = append(steps, repeat(3, func() {})...)
	steps = append(steps, func() { r.refused, r.startErr = first, first })
	// An hour of tries a minute apart.
	steps = append(steps, repeat(60, func() {})...)
	r.run(first, steps...)

	if a, b := strings.Count(r.logs.String(), "first reason"), strings.Count(r.logs.String(), "second reason"); a != 2 || b != 1 {
		t.Fatalf("logged %d and %d times, want 2 and 1:\n%s", a, b, r.logs.String())
	}
}

func TestFirewallKeeperLoadsRarelyWhatWillFailAgain(t *testing.T) {
	// The objects do not load here: nothing that is cheap to check says so.
	lasting := &fs.PathError{Op: "load", Path: "wafio_xdp.o", Err: syscall.EOPNOTSUPP}
	for name, tc := range map[string]struct {
		refused, start error
		loads          int
	}{
		"a load that will fail again":       {nil, lasting, 2},
		"a check that needs no load":        {errors.New("no BTF"), lasting, 2},
		"a failure that another try passes": {nil, errors.New("attach: busy"), 25},
	} {
		t.Run(name, func(t *testing.T) {
			r := newKeeperRun(t)
			r.refused, r.startErr = tc.refused, tc.start
			// 25 tries over 22 minutes: a load every ten.
			r.run(tc.start, repeat(25, func() {})...)
			if r.starts != tc.loads {
				t.Fatalf("%d loads, want %d", r.starts, tc.loads)
			}
		})
	}

	t.Run("new objects are loaded at once", func(t *testing.T) {
		r := newKeeperRun(t)
		r.startErr = lasting
		r.run(lasting, func() {}, func() { r.stamp, r.startErr = "2", nil })
		if r.starts != 1 || r.downs[len(r.downs)-1] != "" {
			t.Fatalf("%d loads, status %q", r.starts, r.downs)
		}
	})
}

func TestFirewallKeeperPutsBackWhatARunningFirewallLost(t *testing.T) {
	r := newKeeperRun(t)
	held := errors.New("attach XDP to eth0: held by program x (id 7)")
	steps := []func(){
		func() {}, // nothing lost
		func() { r.repair = held },
		func() {},
		func() { r.repair, r.restored = nil, []string{"XDP"} },
		func() { r.restored = nil },
		func() { r.repair = wafebpf.ErrInterfaceReplaced },
		func() {}, // the start
	}
	r.run(nil, steps...)

	if want := seconds(5, 5, 5, 10, 5, 5, 20); !slices.Equal(r.pauses, want) {
		t.Fatalf("pauses %v, want %v", r.pauses, want)
	}
	if r.stops != 1 || r.starts != 1 {
		t.Fatalf("%d stops and %d starts, want 1 and 1", r.stops, r.starts)
	}
	want := []string{held.Error(), held.Error(), "", wafebpf.ErrInterfaceReplaced.Error(), ""}
	if !slices.Equal(r.downs, want) {
		t.Fatalf("status reasons %q, want %q", r.downs, want)
	}
	if !strings.Contains(r.logs.String(), "XDP had been detached and is attached again") {
		t.Fatalf("no line for the hook put back:\n%s", r.logs.String())
	}
}

// A tool that takes the hooks again and again does not get a fast loop.
func TestFirewallKeeperSlowsDownForAHookThatDoesNotHold(t *testing.T) {
	r := newKeeperRun(t)
	busy := errors.New("busy")
	var steps []func()
	for range 4 {
		steps = append(steps, func() { r.repair = busy }, func() { r.repair = nil })
	}
	r.run(nil, steps...)
	if want := seconds(5, 5, 5, 10, 5, 20, 5, 40); !slices.Equal(r.pauses, want) {
		t.Fatalf("pauses %v, want %v", r.pauses, want)
	}
}

// Something that takes a hook off again each time it is back does not get a
// repair at every check, and the status says what goes on.
func TestFirewallKeeperSlowsDownForAHookThatIsTakenOffAgain(t *testing.T) {
	r := newKeeperRun(t)
	r.restored = []string{wafebpf.HookXDP} // gone at every look
	steps := repeat(800, func() {})
	steps = append(steps, func() { r.restored = nil })
	steps = append(steps, repeat(30, func() {})...)
	var before int
	steps = append(steps, func() { before, r.restored = r.repairs, []string{wafebpf.HookXDP} })
	start := r.clock
	r.run(nil, steps...)

	// A check every 5 s: without the back-off this is 720 repairs an hour.
	if perHour := float64(before) / r.clock.Sub(start).Hours(); perHour < 40 || perHour > 75 {
		t.Fatalf("%.0f repairs an hour", perHour)
	}
	if !slices.ContainsFunc(r.downs, func(d string) bool { return strings.Contains(d, "keeps being detached") }) {
		t.Fatalf("status reasons %q", r.downs)
	}
	if n := strings.Count(r.logs.String(), "keeps being detached"); n > 2 {
		t.Fatalf("logged %d times", n)
	}
	// One that held is put back at once when it is lost again.
	if r.repairs != before+1 {
		t.Fatalf("%d repairs after a quiet time, want 1", r.repairs-before)
	}
}

// A firewall that stops takes its pins with it.
func TestTakingTheFirewallDownForgetsThePins(t *testing.T) {
	pins := []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:9090")}
	pinnedCPEndpoints.Store(&pins)
	answeredCPEndpoints.Store(&pins)
	t.Cleanup(func() { pinnedCPEndpoints.Store(nil); answeredCPEndpoints.Store(nil) })
	takeDownFirewall(wafebpf.NewManager(wafebpf.ManagerConfig{}, nil))
	if pinnedCPEndpoints.Load() != nil || answeredCPEndpoints.Load() != nil {
		t.Fatal("pins of the map that is gone still count")
	}
}

func TestAPushWaitsForAFirewallThatStarts(t *testing.T) {
	applied := make(chan error, 1)
	firewallStartMu.Lock()
	// Refused as soon as it is read: nothing but the lock can hold it back.
	go func() { applied <- applyEBPFBundle([]byte(`not a bundle`), 7) }()
	select {
	case <-applied:
		firewallStartMu.Unlock()
		t.Fatal("applied while the firewall starts")
	case <-time.After(time.Second):
	}
	firewallStartMu.Unlock()
	if err := <-applied; err == nil {
		t.Fatal("applied what is no bundle")
	}
}

// A stream ends when the current policy is asked for, not for a request from
// before it was there.
func TestAStreamEndsForAResyncOfItsOwnTime(t *testing.T) {
	resyncEBPFGRPCStream()
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	asked := stopOnResync(ctx, stop)
	select {
	case <-ctx.Done():
		t.Fatal("ended by a request from before the stream")
	case <-time.After(200 * time.Millisecond):
	}
	resyncEBPFGRPCStream()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("not ended")
	}
	if !asked() {
		t.Fatal("not told apart from another end")
	}
}

// The warnings name the port the control plane is configured on, also before a
// stream is set up.
func TestTheFirstRestoreNamesTheConfiguredPort(t *testing.T) {
	t.Setenv(envFirewallStateFile, filepath.Join(t.TempDir(), "s.json"))
	t.Cleanup(func() { hostControlPlane.Store(nil) })
	RestoreHostFirewall(context.Background(), "192.0.2.1:7443", nil)
	if port := currentFirewallEnv().controlPlanePort; port != 7443 {
		t.Fatalf("port %d, want 7443", port)
	}
}
