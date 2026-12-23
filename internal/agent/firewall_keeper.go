package agent

// One failed start does not leave the host without its kernel firewall until
// somebody restarts the agent, and neither does a hook that is detached later:
// the keeper tries again, beside everything else the agent does.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

const (
	firewallRetryFirst = 5 * time.Second
	firewallRetryMax   = time.Minute
	firewallCheckEvery = 5 * time.Second
	// firewallLogEvery: the same reason is logged once in this time.
	firewallLogEvery = time.Hour
	// firewallFastTries: how many more loads follow at the usual pace after one
	// that failed in a lasting way, as such a failure may be a passing one after
	// all.
	firewallFastTries = 2
	// firewallLoadEvery: how often the eBPF objects are loaded although what
	// can be checked without them says that it will fail again.
	firewallLoadEvery = 10 * time.Minute
)

// firewallStartMu is held while the firewall starts or stops under a running
// agent. A push from the control plane waits, so that the saved policy never
// lands on top of a newer one.
var firewallStartMu sync.Mutex

type firewallKeeper struct {
	// preflight checks what needs no load; start brings the firewall up with
	// its policy; files changes when the eBPF objects do.
	preflight func() error
	start     func(context.Context) error
	files     func() string
	// lost lists the detached hooks of the running firewall; repair puts them
	// back.
	lost   func() ([]string, error)
	repair func(_ context.Context, skip ...string) ([]string, error)
	stop   func()
	down   func(reason string, nextTry time.Time)
	now    func() time.Time
	wait   func(context.Context, time.Duration) bool

	logged  map[string]time.Time
	loadAt  time.Time // of the last load
	loadOf  string    // files then
	lasting error     // what it said, while another load would say the same
	said    int       // how many loads in a row said so

	hooks map[string]*hookHold // of the running firewall, by name
}

// hookHold paces the repair of one hook.
type hookHold struct {
	tried time.Time     // when it was last put back, or that was tried
	wait  time.Duration // how long from then it is left
	seen  bool          // it is known to be off
	why   error         // why it could not be put back, nil when it was
}

// heldError: hooks are still off, and the next of them is tried again at until.
type heldError struct {
	why   error
	until time.Time
}

func (e *heldError) Error() string { return e.why.Error() }

func (e *heldError) Unwrap() error { return e.why }

// keepHostFirewall runs the keeper of mgr until the returned function, which
// waits for it. failed is why mgr did not start, nil when it did.
func keepHostFirewall(ctx context.Context, cfg HostConfig, mgr *wafebpf.Manager, failed error) (stop func()) {
	k := &firewallKeeper{
		preflight: mgr.Preflight,
		start:     func(ctx context.Context) error { return bringUpFirewall(ctx, cfg.GRPCServer, mgr) },
		files:     func() string { return loadStamp(cfg.EBPFInterface, cfg.EBPFXDPObject, cfg.EBPFTCObject) },
		lost:      mgr.LostHooks,
		repair: func(ctx context.Context, skip ...string) ([]string, error) {
			return repairFirewall(ctx, mgr, skip...)
		},
		stop: func() { takeDownFirewall(mgr) },
		down: mgr.SetDown,
		now:  time.Now,
		wait: func(ctx context.Context, d time.Duration) bool {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(d):
				return true
			}
		},
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		k.run(ctx, failed)
	}()
	return func() {
		cancel()
		<-done
	}
}

// run tries a stopped firewall again, and puts back what a running one lost,
// after firewallRetryFirst growing to firewallRetryMax, without end.
func (k *firewallKeeper) run(ctx context.Context, failed error) {
	k.logged, k.hooks = map[string]time.Time{}, map[string]*hookHold{}
	err, stopped := failed, failed != nil
	if stopped {
		k.loaded(failed)
	}
	delay := firewallRetryFirst
	var wholeSince time.Time // zero: since the agent started
	for {
		pause := firewallCheckEvery
		var held *heldError
		switch {
		case errors.As(err, &held):
			pause = min(pause, held.until.Sub(k.now()))
			k.down(err.Error(), held.until)
			k.once(err.Error(), fmt.Sprintf("kernel firewall incomplete: %v (next try at %s)", err, held.until.UTC().Format(time.RFC3339)))
		case err != nil:
			pause, delay = delay, min(2*delay, firewallRetryMax)
			k.down(err.Error(), k.now().Add(pause))
			what := "kernel firewall incomplete"
			if stopped {
				what = "eBPF start failed, continuing without kernel firewall"
			}
			k.once(err.Error(), fmt.Sprintf("%s: %v (next try in %s)", what, err, pause))
		}
		if !k.wait(ctx, pause) {
			return
		}
		before := err
		if stopped {
			if err = k.attempt(ctx); err == nil {
				stopped = false
				log.Printf("eBPF kernel firewall active")
			}
		} else {
			var restored []string
			restored, err = k.putBack(ctx)
			if len(restored) > 0 {
				line := strings.Join(restored, " and ") + " had been detached and is attached again"
				k.once(line, "eBPF firewall: "+line)
			}
			if errors.Is(err, wafebpf.ErrInterfaceReplaced) {
				k.stop()
				stopped = true
				clear(k.hooks)
			}
		}
		switch {
		case before != nil && err == nil:
			wholeSince = k.now()
			k.down("", time.Time{})
		case before == nil && err != nil && k.now().Sub(wholeSince) >= firewallRetryMax:
			// It held for a while: this is a new failure.
			delay = firewallRetryFirst
		}
	}
}

// putBack repairs a running firewall. A lost hook is put back at once, then ever
// more slowly while it does not hold or cannot be put back. Each hook has its own
// pace: one that something keeps taking off does not hold back the others.
func (k *firewallKeeper) putBack(ctx context.Context) ([]string, error) {
	lost, err := k.lost()
	if err != nil {
		return nil, err
	}
	now := k.now()
	for name, h := range k.hooks {
		h.seen = h.seen && slices.Contains(lost, name)
	}
	var due, left []string
	for _, name := range lost {
		h := k.hooks[name]
		if h == nil {
			h = &hookHold{}
			k.hooks[name] = h
		}
		if !h.seen && now.Sub(h.tried) >= firewallRetryMax {
			h.wait = 0 // it held: a new fault
		}
		h.seen = true
		if now.Before(h.tried.Add(h.wait)) {
			left = append(left, name)
		} else {
			due = append(due, name)
		}
	}
	var restored []string
	if len(due) > 0 {
		var failed error
		restored, failed = k.repair(ctx, left...)
		if errors.Is(failed, wafebpf.ErrInterfaceReplaced) {
			return restored, failed
		}
		for _, name := range due {
			h := k.hooks[name]
			h.tried, h.wait = now, min(max(2*h.wait, firewallRetryFirst), firewallRetryMax)
			h.why = failed
			if slices.Contains(restored, name) {
				h.why, h.seen = nil, false
			}
		}
	}
	return restored, k.stillOff(lost, restored)
}

// stillOff is the error for the hooks of lost that are not among restored, nil
// without any.
func (k *firewallKeeper) stillOff(lost, restored []string) error {
	var whys []error
	var taken []string
	var until time.Time
	for _, name := range lost {
		if slices.Contains(restored, name) {
			continue
		}
		h := k.hooks[name]
		if next := h.tried.Add(h.wait); until.IsZero() || next.Before(until) {
			until = next
		}
		switch {
		case h.why == nil:
			taken = append(taken, name)
		case !slices.Contains(whys, h.why):
			whys = append(whys, h.why)
		}
	}
	if len(taken) > 0 {
		whys = append(whys, fmt.Errorf("%s keeps being detached: something on this host removes it", strings.Join(taken, " and ")))
	}
	if len(whys) == 0 {
		return nil
	}
	return &heldError{errors.Join(whys...), until}
}

// once logs line unless the same key was logged in the last firewallLogEvery.
func (k *firewallKeeper) once(key, line string) {
	now := k.now()
	maps.DeleteFunc(k.logged, func(_ string, at time.Time) bool { return now.Sub(at) >= firewallLogEvery })
	if _, ok := k.logged[key]; ok {
		return
	}
	k.logged[key] = now
	log.Print(line)
}

// attempt starts the stopped firewall. The objects are loaded when what can be
// checked without them is right and no earlier loads rule it out, and every
// firewallLoadEvery in any case.
func (k *firewallKeeper) attempt(ctx context.Context) error {
	refused := k.preflight()
	if k.now().Sub(k.loadAt) < firewallLoadEvery {
		if refused != nil {
			return refused
		}
		if k.lasting != nil && k.said > firewallFastTries && k.files() == k.loadOf {
			return k.lasting
		}
	}
	err := k.start(ctx)
	k.loaded(err)
	return err
}

// loaded notes what a load that ended in err tells about the next one.
func (k *firewallKeeper) loaded(err error) {
	stamp := k.files()
	if stamp != k.loadOf || !wafebpf.LastingStartError(err) {
		k.said = 0
	}
	k.loadAt, k.loadOf, k.lasting = k.now(), stamp, nil
	if wafebpf.LastingStartError(err) {
		k.lasting = err
		k.said++
	}
}

// loadStamp changes when a load could end differently: an object file, the
// interface or its MTU.
func loadStamp(iface string, paths ...string) string {
	stamps := slices.Clone(paths)
	for i, path := range paths {
		if info, err := os.Stat(path); err == nil {
			stamps[i] = fmt.Sprintf("%d/%d", info.ModTime().UnixNano(), info.Size())
		}
	}
	if found, err := net.InterfaceByName(iface); err == nil {
		stamps = append(stamps, fmt.Sprintf("if %d mtu %d", found.Index, found.MTU))
	}
	return strings.Join(stamps, ";")
}

// bringUpFirewall starts a firewall that was not running, in the order of a
// start of the agent: attach, saved policy, forwarded connections, then the
// current policy of the control plane.
func bringUpFirewall(ctx context.Context, serverAddr string, mgr *wafebpf.Manager) error {
	firewallStartMu.Lock()
	defer firewallStartMu.Unlock()
	if err := mgr.Start(ctx); err != nil {
		return err
	}
	if enricher := currentGeoEnricher(); enricher != nil {
		enricher.Forget()
	}
	RestoreHostFirewall(ctx, serverAddr, mgr)
	resyncEBPFGRPCStream()
	return nil
}

// repairFirewall puts back the detached hooks of mgr. The maps kept the policy.
// Only while XDP was off could connections open unseen and a push of the policy
// be refused: then the forwarded connections are taken over and the control
// plane is asked for its policy again.
func repairFirewall(ctx context.Context, mgr *wafebpf.Manager, skip ...string) ([]string, error) {
	restored, err := mgr.Repair(skip...)
	if slices.Contains(restored, wafebpf.HookXDP) {
		mgr.TakeOverForwarded(ctx)
		resyncEBPFGRPCStream()
	}
	return restored, err
}

// takeDownFirewall stops a firewall whose interface is gone.
func takeDownFirewall(mgr *wafebpf.Manager) {
	firewallStartMu.Lock()
	defer firewallStartMu.Unlock()
	defer wafebpf.LockFirewallWrites()()
	if err := mgr.Stop(); err != nil {
		log.Printf("eBPF stop error: %v", err)
	}
	// The map that held the pins is gone: the next start pins again, also when
	// the control plane cannot be looked up then.
	pinnedCPEndpoints.Store(nil)
	answeredCPEndpoints.Store(nil)
}
