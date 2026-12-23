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
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
)

// attachProbe attaches one probe of the table with its program of progs.
func attachProbe(probe traceProbe, progs map[string]*ebpf.Program) (link.Link, error) {
	switch {
	case probe.raw:
		return link.AttachRawTracepoint(link.RawTracepointOptions{Name: probe.name, Program: progs[probe.funcName]})
	case probe.kprobe:
		return attachFunction(probe, progs)
	case probe.group == "fentry":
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
	if prog := progs[probe.instead]; prog != nil {
		var insteadErr error
		if prog.Type() == ebpf.Tracing {
			l, insteadErr = link.AttachTracing(link.TracingOptions{Program: prog})
		} else {
			twins = slices.DeleteFunc(twins, func(name string) bool { return !found[name] })
			l, insteadErr = link.KprobeMulti(prog, link.KprobeMultiOptions{Symbols: twins})
		}
		if insteadErr == nil {
			return l, nil
		}
		err = fmt.Errorf("%v; %s: %v", err, probe.instead, insteadErr)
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

// demandProbe is a probe that is attached only while a policy needs its events
// (traceProbe.onDemand). It has a lock of its own: policy changes reach it with the
// engine's lock held, Start, Stop and Status with the manager's.
type demandProbe struct {
	mu    sync.Mutex
	probe traceProbe
	progs map[string]*ebpf.Program // nil while the manager does not run
	// openCtl: the map with the switch of the probe for the file of an open
	// (traceOpenFile), nil for another probe.
	openCtl *ebpf.Map
	link    link.Link
	err     error // why it is not attached although it is needed
}

// ready gives the probe the programs of a new run.
func (d *demandProbe) ready(probe traceProbe, progs map[string]*ebpf.Program, openCtl *ebpf.Map) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.probe, d.progs, d.openCtl = probe, progs, openCtl
}

// need attaches the probe, before it returns, or takes it off.
func (d *demandProbe) need(needed bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case !needed && d.link != nil && !attachesAgain(d.progs[d.probe.funcName]):
		d.err = d.turn(0)
	case !needed:
		d.detachLocked()
	case d.link != nil:
		d.err = d.turn(traceOpenFile)
	case d.progs != nil:
		if d.link, d.err = attachProbe(d.probe, d.progs); d.err == nil {
			if err := d.turn(traceOpenFile); err != nil {
				d.detachLocked()
				d.err = err
			}
		}
	}
	return d.err
}

// attachesAgain reports whether the kernel attaches the program a second time after its
// link is closed: an fentry program only from Linux 5.13 on.
func attachesAgain(prog *ebpf.Program) bool {
	version, err := features.LinuxVersionCode()
	return prog.Type() != ebpf.Tracing || err == nil && version >= 5<<16|13<<8
}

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

// report adds the probe to a status when a policy needs it.
func (d *demandProbe) report(s *TraceStatus) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.link != nil:
		s.ExpectedProbes++
		s.Probes++
		s.ProbeNames = append(s.ProbeNames, d.probe.label())
	case d.err != nil:
		s.ExpectedProbes++
		s.MissingProbes[d.probe.label()] = d.err.Error()
	}
}
