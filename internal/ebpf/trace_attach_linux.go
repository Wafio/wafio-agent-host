//go:build linux

package ebpf

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
)

// attachProbe attaches one probe of the table with its program of progs.
func attachProbe(probe traceProbe, progs map[string]*ebpf.Program) (link.Link, error) {
	switch {
	case probe.raw:
		return link.AttachRawTracepoint(link.RawTracepointOptions{Name: probe.name, Program: progs[probe.funcName]})
	case probe.kprobe:
		return attachFunction(probe, progs)
	case probe.group == "fexit":
		return link.AttachTracing(link.TracingOptions{Program: progs[probe.funcName]})
	}
	return link.Tracepoint(probe.group, probe.name, progs[probe.funcName], nil)
}

// attachFunction puts a kprobe on the function of the probe. When the kernel has that
// function and refuses the probe, probe.instead takes its place: it allows none there, or
// a module has a function of the same name. The kernel answers EINVAL to a refused probe,
// which the library reports as a missing function (os.ErrNotExist), so the symbol table
// decides. One that cannot be read hides nothing: the error is then another one.
//
// On a kernel without a dispatcher of the 32-bit calls, such as Debian 11's 5.10, each of
// their functions gets the program, and the link comes with a missingCalls when some do not.
func attachFunction(probe traceProbe, progs map[string]*ebpf.Program) (link.Link, error) {
	l, err := link.Kprobe(probe.name, progs[probe.funcName], nil)
	if err == nil {
		return l, nil
	}
	table, openErr := os.Open("/proc/kallsyms")
	if openErr != nil {
		return nil, fmt.Errorf("probe %s: %v (%v)", probe.name, err, openErr)
	}
	defer func() { _ = table.Close() }() // read only
	names := append(ia32Syscalls(), probe.name)
	for _, call := range tracedSyscalls() {
		names = append(names, "__x64_sys_"+call)
	}
	found, readErr := kernelFunctions(table, names)
	if readErr != nil {
		return nil, fmt.Errorf("probe %s: %v (%v)", probe.name, err, readErr)
	}
	ia32 := slices.Contains(probe.instead, "trace_ia32_sys_functions")
	twins, missing := foundIA32(found)
	if !found[probe.name] && (!ia32 || len(twins) == 0) {
		return nil, err
	}
	for _, instead := range probe.instead {
		prog := progs[instead]
		if prog == nil {
			continue
		}
		var insteadErr error
		if prog.Type() == ebpf.Tracing {
			l, insteadErr = link.AttachTracing(link.TracingOptions{Program: prog})
		} else {
			functions := []string{probe.name}
			if ia32 {
				functions = twins
			}
			l, insteadErr = link.KprobeMulti(prog, link.KprobeMultiOptions{Symbols: functions})
		}
		if insteadErr == nil && ia32 {
			return l, missing.orNil()
		} else if insteadErr == nil {
			return l, nil
		}
		err = fmt.Errorf("%v; %s: %v", err, instead, insteadErr)
	}
	if ia32 {
		return attachEach(twins, progs[probe.funcName], missing)
	}
	return nil, fmt.Errorf("the kernel has %s and refuses a probe on it: %v", probe.name, err)
}

// kprobes are the probes of one program on many functions.
type kprobes struct {
	link.Link // the first
	more      []link.Link
}

func (k kprobes) Close() error {
	errs := []error{k.Link.Close()}
	for _, l := range k.more {
		errs = append(errs, l.Close())
	}
	return errors.Join(errs...)
}

// missingCalls says which 32-bit calls a probe that is attached misses, and why.
type missingCalls map[string]string

func (m missingCalls) Error() string { return fmt.Sprintf("without %v", map[string]string(m)) }

func (m missingCalls) orNil() error {
	if len(m) == 0 {
		return nil
	}
	return m
}

// foundIA32 are the functions of ia32Syscalls that the kernel has, and the calls it has for
// 64-bit programs only.
func foundIA32(found map[string]bool) (functions []string, missing missingCalls) {
	missing = missingCalls{}
	for _, name := range ia32Syscalls() {
		if found[name] {
			functions = append(functions, name)
		}
	}
	for _, call := range tracedSyscalls() {
		if found["__x64_sys_"+call] && !slices.ContainsFunc(ia32Functions(call), func(name string) bool { return found[name] }) {
			missing["32-bit "+call] = "the kernel names no function for it"
		}
	}
	return functions, missing
}

// attachEach puts a kprobe with prog on each function, for a kernel that has no link for
// many of them (before Linux 5.18), and adds those that refuse it to missing.
func attachEach(functions []string, prog *ebpf.Program, missing missingCalls) (link.Link, error) {
	var links []link.Link
	for _, name := range functions {
		l, err := link.Kprobe(name, prog, nil)
		if err != nil {
			missing[name] = err.Error()
			continue
		}
		links = append(links, l)
	}
	if len(links) == 0 {
		return nil, missing
	}
	return kprobes{links[0], links[1:]}, missing.orNil()
}

// kernelFunctions says which of the functions a symbol table (/proc/kallsyms) names. The
// kernel hides their addresses from the agent, which has no CAP_SYSLOG.
func kernelFunctions(table io.Reader, names []string) (map[string]bool, error) {
	found := make(map[string]bool, len(names))
	for _, name := range names {
		found[name] = false
	}
	lines := bufio.NewScanner(table)
	for lines.Scan() {
		fields := strings.Fields(lines.Text()) // address type name [module]
		if len(fields) < 3 || !strings.ContainsAny(fields[1], "tTwW") {
			continue
		}
		if _, wanted := found[fields[2]]; wanted {
			found[fields[2]] = true
		}
	}
	return found, lines.Err()
}

// demandWait is how long a push waits for its probes. The kernel mostly attaches them in a
// fraction of that; one that takes longer is attached when the kernel is ready.
const demandWait = time.Second

// demandProbe is a probe that is attached only while a policy or Kill blocking needs its
// events (traceProbe.onDemand). The kernel can take seconds to attach it or to take it off,
// so follow does one after the other, with every lock free.
type demandProbe struct {
	probe  traceProbe // does not change
	attach func(traceProbe, map[string]*ebpf.Program) (link.Link, error)

	// mu is held for moments only: policy changes take it with the engine's lock, which the
	// kills wait for, and Start, Stop and Status with the manager's.
	mu    sync.Mutex
	progs map[string]*ebpf.Program // nil while the manager does not run
	// openCtl: the map with the switch of the probe for the file of an open
	// (traceOpenFile), nil for another probe.
	openCtl *ebpf.Map
	missing string        // why progs has no program for the probe, when it has none
	needed  bool          // the last wish
	tried   bool          // follow tried to attach it for that wish
	stopped bool          // what is attached, or comes yet, is of a run that ended
	leaving bool          // the kernel takes link off
	settled chan struct{} // follow closes it when it ends, nil when it does not run
	link    link.Link
	err     error // why it is not attached although it is needed
}

func newDemandProbes() (probes []*demandProbe) {
	for _, p := range traceProbes {
		if p.onDemand != nil {
			probes = append(probes, &demandProbe{probe: p, attach: attachProbe})
		}
	}
	return probes
}

// readyDemandProbe gives the probe the programs of a new run.
func (tm *TraceManager) readyDemandProbe(probe traceProbe, coll *ebpf.Collection, missing string) {
	for _, d := range tm.demand {
		if d.probe.label() != probe.label() {
			continue
		}
		d.mu.Lock()
		d.progs, d.missing = coll.Programs, missing
		if probe.name == "security_file_open" {
			d.openCtl = coll.Maps[traceMapOpenCtl]
		}
		d.mu.Unlock()
	}
}

// awaitDemand waits demandWait at most for the BPF-LSM tables and the probes that the last
// change wants, and logs the probes that are not attached. Its callers hold no lock that a
// kill waits for.
func (tm *TraceManager) awaitDemand() {
	limit := time.After(demandWait)
	if tm.lsmSettled(limit) {
		tm.demandSettled(limit)
	}
	for _, d := range tm.demand {
		if _, missing := d.state(); missing != "" {
			tm.log.Printf("probe on %s not attached: %s", d.probe.label(), missing)
		}
	}
}

// demandSettled waits until every probe on demand is as the last wish wants it, or until
// limit (nil: none), and reports whether they are.
func (tm *TraceManager) demandSettled(limit <-chan time.Time) bool {
	for _, d := range tm.demand {
		d.mu.Lock()
		settled := d.settled
		d.mu.Unlock()
		if settled == nil {
			continue
		}
		select {
		case <-settled:
		case <-limit:
			return false
		}
	}
	return true
}

// closeCollection closes the collection of a run whose links are closed. A probe that the
// kernel still attaches uses its programs, so then that waits.
func (tm *TraceManager) closeCollection(coll *ebpf.Collection) {
	if tm.demandSettled(time.After(0)) {
		coll.Close()
		return
	}
	go func() {
		tm.demandSettled(nil)
		coll.Close()
	}()
}

// need has the probe attached, or taken off, and does not wait for that.
func (d *demandProbe) need(needed bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.needed, d.tried, d.err = needed, false, nil
	d.followLocked()
}

// stop has the probe taken off until the next ready, also one that is attached later.
func (d *demandProbe) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.progs, d.openCtl, d.err, d.stopped = nil, nil, nil, true
	d.followLocked()
}

func (d *demandProbe) followLocked() {
	if d.settled == nil {
		d.settled = make(chan struct{})
		go d.follow()
	}
}

// follow attaches the probe and takes it off until it is as the last wish wants it.
func (d *demandProbe) follow() {
	d.mu.Lock()
	defer d.mu.Unlock()
	// Before Linux 5.13 an fexit probe that was taken off cannot come back: it stays until stop.
	asked, stays := d.probe.group != "fexit", false
	for {
		wanted := d.needed && d.progs != nil
		switch {
		case d.link != nil && !d.stopped && !wanted && !asked:
			d.unlocked(func() { stays = !exitProbesComeBack() })
			asked = true
		case d.link != nil && (d.stopped || !wanted && !stays):
			_ = d.turn(0) // else a kill candidate waits for the end of its open
			d.leaving = true
			d.unlocked(func() { _ = d.link.Close() }) // the kernel drops the link with its fd
			d.link, d.leaving = nil, false
		case d.stopped:
			d.stopped = false
		case d.link == nil && wanted && !d.tried:
			d.tried = true
			d.attachUnlocked()
		default:
			close(d.settled)
			d.settled = nil
			return
		}
	}
}

// unlocked runs what the kernel can take seconds for.
func (d *demandProbe) unlocked(slow func()) {
	d.mu.Unlock()
	defer d.mu.Lock()
	slow()
}

func (d *demandProbe) attachUnlocked() {
	progs := d.progs
	if progs[d.probe.funcName] == nil {
		d.err = errors.New(d.missing)
		return
	}
	var l link.Link
	var err error
	d.unlocked(func() { l, err = d.attach(d.probe, progs) })
	if err == nil {
		if err = d.turn(traceOpenFile); err != nil {
			d.unlocked(func() { _ = l.Close() })
			l = nil
		}
	}
	if d.probe.mayBeAbsent && errors.Is(err, os.ErrNotExist) {
		err = nil // this kernel was built without the function
	}
	d.link, d.err = l, err
}

// exitProbesComeBack tries once whether this kernel attaches an fexit program again after
// it was taken off, which Linux does since 5.13. It tries on a function that the kernel has
// for its own tests and calls nowhere else.
var exitProbesComeBack = sync.OnceValue(func() bool {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFExit, AttachTo: "bpf_fentry_test1", License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	})
	if err != nil {
		return false
	}
	defer func() { _ = prog.Close() }()
	for range 2 {
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			return false
		}
		_ = l.Close()
	}
	return true
})

// turn sets the switch of the probe for the file of an open. Without open results no
// event waits for its file.
func (d *demandProbe) turn(bit uint32) error {
	if d.openCtl == nil {
		return nil
	}
	var ctl traceOpenCtl
	if err := d.openCtl.Lookup(uint32(0), &ctl); err != nil {
		return err
	}
	if ctl.Defer == 0 {
		return errors.New("open results are off")
	}
	ctl.Defer = ctl.Defer&^traceOpenFile | bit
	return d.openCtl.Put(uint32(0), ctl)
}

// state reports whether the probe is attached, also when nothing needs it any more, or why
// it is not although it is needed.
func (d *demandProbe) state() (attached bool, missing string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	wanted := d.needed && d.progs != nil
	switch {
	case d.link != nil && !(d.leaving && wanted):
		return true, ""
	case d.settled != nil && wanted:
		return false, "the kernel is still attaching it"
	case d.err != nil && wanted: // the kernel may answer for a wish that has changed since
		return false, d.err.Error()
	}
	return false, ""
}

// report adds the probe to a status.
func (d *demandProbe) report(s *TraceStatus) {
	attached, missing := d.state()
	switch {
	case attached:
		s.ExpectedProbes++
		s.Probes++
		s.ProbeNames = append(s.ProbeNames, d.probe.label())
	case missing != "":
		s.ExpectedProbes++
		s.MissingProbes[d.probe.label()] = missing
	}
}
