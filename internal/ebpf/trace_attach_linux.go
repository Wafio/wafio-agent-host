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
	twins := ia32Syscalls()
	found, readErr := kernelFunctions(table, append(twins, probe.name))
	if readErr != nil {
		return nil, fmt.Errorf("probe %s: %v (%v)", probe.name, err, readErr)
	}
	if !found[probe.name] {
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
			if instead == "trace_ia32_sys_functions" {
				functions = slices.DeleteFunc(twins, func(name string) bool { return !found[name] })
			}
			l, insteadErr = link.KprobeMulti(prog, link.KprobeMultiOptions{Symbols: functions})
		}
		if insteadErr == nil {
			return l, nil
		}
		err = fmt.Errorf("%v; %s: %v", err, instead, insteadErr)
	}
	return nil, fmt.Errorf("the kernel has %s and refuses a probe on it: %v", probe.name, err)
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

// demandProbe is a probe that is attached only while a policy or Kill blocking needs its
// events (traceProbe.onDemand). It has a lock of its own: policy changes reach it with the
// engine's lock held, Start, Stop and Status with the manager's.
type demandProbe struct {
	probe traceProbe // does not change

	mu    sync.Mutex
	progs map[string]*ebpf.Program // nil while the manager does not run
	// openCtl: the map with the switch of the probe for the file of an open
	// (traceOpenFile), nil for another probe.
	openCtl *ebpf.Map
	missing string // why progs has no program for the probe, when it has none
	needed  bool
	leaving bool // release takes it off and attaches it again if it is needed then
	link    link.Link
	err     error // why it is not attached although it is needed
}

func newDemandProbes() (probes []*demandProbe) {
	for _, p := range traceProbes {
		if p.onDemand != nil {
			probes = append(probes, &demandProbe{probe: p})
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

// need attaches the probe, before it returns, or has it taken off soon after: that can take
// the kernel tenths of a second, and the caller holds the lock that the kills wait for. When
// the probe is on its way off, release attaches it again after that.
func (d *demandProbe) need(needed bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.needed = needed
	if needed {
		d.attachLocked()
		return d.err
	}
	d.err = nil
	if d.link != nil {
		go d.release()
	}
	return nil
}

func (d *demandProbe) attachLocked() {
	switch {
	case d.link != nil || d.leaving || d.progs == nil:
	case d.progs[d.probe.funcName] == nil:
		d.err = errors.New(d.missing)
	default:
		d.link, d.err = attachProbe(d.probe, d.progs)
		if d.probe.mayBeAbsent && errors.Is(d.err, os.ErrNotExist) {
			d.err = nil // this kernel was built without the function
		}
		if d.link != nil {
			if err := d.turn(traceOpenFile); err != nil {
				go func(l link.Link) { _ = l.Close() }(d.link) // the caller does not wait for that either
				d.link, d.err = nil, err
			}
		}
	}
}

// release takes the probe off unless it is needed again, or could not come back: then it
// stays until stop. The kernel detaches it with the lock free, and an fexit program can be
// attached again only after that.
func (d *demandProbe) release() {
	if d.probe.group == "fexit" && !exitProbesComeBack() {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.needed || d.link == nil {
		return
	}
	l := d.link
	_ = d.turn(0) // as detachLocked
	d.link, d.leaving = nil, true
	d.mu.Unlock()
	_ = l.Close()
	d.mu.Lock()
	d.leaving = false
	if d.needed {
		d.attachLocked()
	}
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

// stop takes the probe off until the next ready.
func (d *demandProbe) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.detachLocked()
	d.progs = nil
}

func (d *demandProbe) detachLocked() {
	if d.link != nil {
		_ = d.turn(0)      // else a kill candidate waits for the end of its open
		_ = d.link.Close() // the kernel drops the link with its fd
	}
	d.link, d.err = nil, nil
}

// report adds the probe to a status when a policy needs it, or when it is attached still.
func (d *demandProbe) report(s *TraceStatus) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.link != nil || d.leaving:
		s.ExpectedProbes++
		s.Probes++
		s.ProbeNames = append(s.ProbeNames, d.probe.label())
	case d.err != nil:
		s.ExpectedProbes++
		s.MissingProbes[d.probe.label()] = d.err.Error()
	}
}
