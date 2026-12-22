//go:build linux

package ebpf

import (
	"net/netip"
	"testing"
)

type edit = func(*cEvent)

func with(edits ...edit) edit {
	return func(e *cEvent) {
		for _, f := range edits {
			f(e)
		}
	}
}

func file(s string) edit        { return func(e *cEvent) { copy(e.Filename[:], s) } }
func argv(s string) edit        { return func(e *cEvent) { copy(e.Args[:], s) } }
func severity(s uint32) edit    { return func(e *cEvent) { e.Severity = s } }
func detail(d uint32) edit      { return func(e *cEvent) { e.Detail = d } }
func eventFlags(f uint32) edit  { return func(e *cEvent) { e.Flags = f } }
func result(v int64) edit       { return func(e *cEvent) { e.RetVal = v } }
func procFlags(f uint32) edit   { return func(e *cEvent) { e.ProcFlags |= f } }
func verdict(a, id uint32) edit { return func(e *cEvent) { e.Action, e.PolicyID = a, id } }
func opened(fd int64) edit      { return with(procFlags(traceEvtOpenResult), result(fd)) }
func signalled(errno int32) edit {
	return func(e *cEvent) { e.SignalAttempted, e.SignalResult = 1, errno }
}

// peer sets the address family, the address bytes and the port in host order.
func peer(address string, port uint16) edit {
	a := netip.MustParseAddr(address)
	return func(e *cEvent) {
		e.AddrFamily = 2
		if a.Is6() {
			e.AddrFamily = 10
		}
		e.Port = port
		copy(e.Addr[:], a.AsSlice())
	}
}

func rec(name string, event uint32, edits ...edit) recordSpec {
	return recordSpec{name: name, event: event, set: with(edits...)}
}

// TestGoldenTraceEvents decodes one record of every event type.
func TestGoldenTraceEvents(t *testing.T) {
	checkRecords(t, "decode_events", append(processRecords(), systemRecords()...))
}

func processRecords() []recordSpec {
	return []recordSpec{
		rec("execve", TraceExecve, severity(SevLow), file("/usr/bin/curl"),
			argv("curl\x00-s\x00http://example.com/\x00")),
		rec("execveat cleans the path", TraceExecveat, file("/tmp/./x/../payload"), argv("payload\x00--run")),
		rec("openat of the shadow file", TraceOpen, file("/etc/shadow"), opened(3)),
		rec("connect over IPv4", TraceConnect, peer("93.184.216.34", 443)),
		rec("accept", TraceAccept, detail(5), peer("10.0.0.9", 51022)),
		rec("clone", TraceClone, detail(4300), file("worker")),
		rec("exit", TraceExit, result(1)),
		rec("kill", TraceKill, detail(9), eventFlags(812)),
		rec("unlink", TraceUnlink, severity(SevMedium), file("/var/log/auth.log")),
		rec("rename", TraceRename, file("/tmp/a"), argv("/tmp/b")),
		rec("chmod setuid bit", TraceChmod, file("/usr/local/bin/x"), eventFlags(0o4755)),
		rec("chown", TraceChown, file("/srv/data"), detail(33)),
		rec("setuid", TraceSetuid, detail(0)),
		rec("setgid", TraceSetgid, detail(1001)),
		rec("ptrace attach", TracePtrace, severity(SevHigh), detail(16), eventFlags(812)),
		rec("mount", TraceMount, file("/dev/sda1"), argv("/mnt")),
		rec("umount", TraceUmount, file("/mnt")),
	}
}

func systemRecords() []recordSpec {
	return []recordSpec{
		rec("finit_module", TraceModuleLoad, severity(SevCritical), detail(3), argv("debug=1")),
		rec("mprotect write and execute", TraceMprotect, eventFlags(7)),
		rec("bind over IPv6", TraceBind, peer("2001:db8::1", 8080)),
		rec("raw ESP socket", TraceSocket, detail(0o2000000|3), eventFlags(50), func(e *cEvent) { e.AddrFamily = 2 }),
		rec("listen", TraceListen, detail(4), eventFlags(128)),
		rec("dup3 onto stdout", TraceDup, detail(4), eventFlags(1)),
		rec("pipe2", TracePipe),
		rec("prctl", TracePrctl, detail(38)),
		rec("memfd_create", TraceMemfd, file("payload")),
		rec("init_module", TraceInitModule, severity(SevCritical), argv("x=2")),
		rec("sendto DNS", TraceSendto, peer("8.8.8.8", 53)),
		rec("bpf", TraceBPFSyscall, severity(SevMedium)),
		rec("exec_exit success", TraceExecExit, result(0)),
		rec("connect_exit refused", TraceConnExit, result(-111)),
	}
}
