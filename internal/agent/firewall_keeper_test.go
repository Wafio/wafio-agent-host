package agent

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"os"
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
	k      firewallKeeper
	clock  time.Time
	steps  []func()
	pauses []time.Duration
	downs  []string
	starts int
	stops  int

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
		repair:    func(context.Context) ([]string, error) { return r.restored, r.repair },
		stop:      func() { r.stops++ },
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
