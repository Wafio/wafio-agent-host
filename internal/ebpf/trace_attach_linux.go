//go:build linux

package ebpf

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// attachProbe attaches one probe of the table with its program of progs.
func attachProbe(probe traceProbe, progs map[string]*ebpf.Program) (link.Link, error) {
	switch {
	case probe.raw:
		return link.AttachRawTracepoint(link.RawTracepointOptions{Name: probe.name, Program: progs[probe.funcName]})
	case probe.kprobe:
		return attachFunction(probe, progs)
	}
	return link.Tracepoint(probe.group, probe.name, progs[probe.funcName], nil)
}

// attachFunction puts a kprobe on the function of the probe. When the kernel has that
// function and refuses the name, which a module may have too, it goes on the address;
// when it allows no probe there, probe.instead goes on ia32Syscalls. The kernel answers
// EINVAL to a refused probe, which the library reports as a missing function
// (os.ErrNotExist), so the symbol table decides. One that cannot be read hides nothing:
// the error is then another one.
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
	found, readErr := kernelFunctions(table, append(twins, probe.name, "_stext"))
	if readErr != nil {
		return nil, fmt.Errorf("probe %s: %v (%v)", probe.name, err, readErr)
	}
	if found[probe.name] == nil {
		return nil, err
	}
	if offset, ok := offsetFromStart(found, probe.name); ok {
		if l, err := link.Kprobe("_stext", progs[probe.funcName], &link.KprobeOptions{Offset: offset}); err == nil {
			return l, nil
		}
	}
	if prog := progs[probe.instead]; prog != nil {
		twins = slices.DeleteFunc(twins, func(name string) bool { return found[name] == nil })
		if l, err := link.KprobeMulti(prog, link.KprobeMultiOptions{Symbols: twins}); err == nil {
			return l, nil
		}
	}
	return nil, fmt.Errorf("the kernel has %s and refuses a probe on it: %v", probe.name, err)
}

// kernelFunctions finds functions in a symbol table (/proc/kallsyms): the address of
// each one by name, 0 for one of a module and when the kernel hides the addresses.
func kernelFunctions(table io.Reader, names []string) (map[string][]uint64, error) {
	found := make(map[string][]uint64, len(names))
	for _, name := range names {
		found[name] = nil
	}
	lines := bufio.NewScanner(table)
	for lines.Scan() {
		fields := strings.Fields(lines.Text()) // address type name [module]
		if len(fields) < 3 || !strings.ContainsAny(fields[1], "tTwW") {
			continue
		}
		at, wanted := found[fields[2]]
		if !wanted {
			continue
		}
		var addr uint64
		if len(fields) == 3 {
			addr, _ = strconv.ParseUint(fields[0], 16, 64) // 0 when it is no number
		}
		found[fields[2]] = append(at, addr)
	}
	return found, lines.Err()
}

// offsetFromStart is how far the function is from the start of the kernel's code, for a
// name that modules have too. Not ok for one that is not alone outside modules.
func offsetFromStart(found map[string][]uint64, name string) (offset uint64, ok bool) {
	at := slices.DeleteFunc(slices.Clone(found[name]), func(addr uint64) bool { return addr == 0 })
	start := found["_stext"]
	if len(found[name]) < 2 || len(at) != 1 || len(start) != 1 || start[0] == 0 || at[0] < start[0] {
		return 0, false
	}
	return at[0] - start[0], true
}

// demandProbe is the probe that is attached only while a policy needs its events
// (traceProbe.onDemand). It has a lock of its own: policy changes reach it with the
// engine's lock held, Start, Stop and Status with the manager's.
type demandProbe struct {
	mu    sync.Mutex
	probe traceProbe
	progs map[string]*ebpf.Program // nil while the manager does not run
	link  link.Link
	err   error // why it is not attached although it is needed
}

// ready gives the probe the programs of a new run.
func (d *demandProbe) ready(probe traceProbe, progs map[string]*ebpf.Program) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.probe, d.progs = probe, progs
}

// need attaches the probe, before it returns, or takes it off.
func (d *demandProbe) need(needed bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !needed {
		d.detachLocked()
	} else if d.link == nil && d.progs != nil {
		d.link, d.err = attachProbe(d.probe, d.progs)
	}
	return d.err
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
