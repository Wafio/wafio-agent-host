package ebpf

import (
	"encoding/binary"
	"testing"
)

// The kernel sends the address and the length as two numbers.
func TestMprotectArgs(t *testing.T) {
	r := RawTraceEvent{EventType: TraceMprotect}
	binary.LittleEndian.PutUint64(r.Args[:], 0x7f3a5c000000)
	binary.LittleEndian.PutUint64(r.Args[8:], 8192)
	if got := r.ToTraceEvent(0).Args; got != "8192 bytes at 0x7f3a5c000000" {
		t.Errorf("args %q", got)
	}
}

// RWX is what JIT runtimes do as well as shellcode loaders; the description
// must not call every such event shellcode (migration 000113 downgrades the
// JIT runtimes by name).
func TestMprotectDescription(t *testing.T) {
	for prot, want := range map[uint32]string{
		7: "mprotect(RWX) — W^X violation (JIT runtimes do this; shellcode indicator otherwise)",
		6: "mprotect(WX) — W^X violation (JIT runtimes do this; shellcode indicator otherwise)",
		5: "mprotect(RX) — memory made executable",
	} {
		if got := buildDescription(TraceEvent{EventType: TraceMprotect, Flags: prot}); got != want {
			t.Errorf("prot=%d: %q, want %q", prot, got, want)
		}
	}
}
