//go:build linux

package ebpf

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// attachProbe attaches the program of one probe of the table.
func attachProbe(probe traceProbe, prog *ebpf.Program) (link.Link, error) {
	if probe.raw {
		return link.AttachRawTracepoint(link.RawTracepointOptions{Name: probe.name, Program: prog})
	}
	return link.Tracepoint(probe.group, probe.name, prog, nil)
}
