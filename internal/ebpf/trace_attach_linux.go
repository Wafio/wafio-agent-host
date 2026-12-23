//go:build linux

package ebpf

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// attachProbe attaches the program of one probe of the table.
func attachProbe(probe traceProbe, prog *ebpf.Program) (link.Link, error) {
	switch {
	case probe.raw:
		return link.AttachRawTracepoint(link.RawTracepointOptions{Name: probe.name, Program: prog})
	case probe.kprobe:
		return attachFunction(probe, prog)
	}
	return link.Tracepoint(probe.group, probe.name, prog, nil)
}

// attachFunction puts a kprobe on the function of the probe. The kernel answers EINVAL
// to a refused probe, which the library reports as a missing function
// (os.ErrNotExist), so the symbol table decides.
func attachFunction(probe traceProbe, prog *ebpf.Program) (link.Link, error) {
	l, err := link.Kprobe(probe.name, prog, nil)
	if err == nil || !kernelHasFunction(probe.name) {
		return l, err
	}
	return nil, fmt.Errorf("the kernel has %s and refuses a probe on it: %v", probe.name, err)
}

// kernelHasFunction reports whether the symbol table has a function of this name.
// A table that cannot be read hides nothing: the answer is yes.
func kernelHasFunction(name string) bool {
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return true
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	for lines.Scan() { // address type name [module]
		if fields := strings.Fields(lines.Text()); len(fields) > 2 && fields[2] == name && strings.ContainsAny(fields[1], "tTwW") {
			return true
		}
	}
	return lines.Err() != nil
}
