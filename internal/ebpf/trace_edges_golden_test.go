//go:build linux

package ebpf

import (
	"strings"
	"testing"
)

// TestGoldenTraceEdges decodes records that are short, truncated, not UTF-8, relative or otherwise unusual.
func TestGoldenTraceEdges(t *testing.T) {
	specs := append(shapeRecords(), stringRecords()...)
	specs = append(specs, outcomeRecords()...)
	checkRecords(t, "decode_edges", append(specs, pathRecords()...))
}

func shapeRecords() []recordSpec {
	exec := rec("", TraceExecve, file("/bin/true"), procFlags(traceProcProtected), func(e *cEvent) { e.Aux = 7 })
	length := func(name string, n int) recordSpec {
		s := exec
		s.name, s.length = name, n
		return s
	}
	unknown := rec("unknown event type, severity and action", 99, severity(9), verdict(7, 0), file("/etc/shadow"))
	unknown.differs = func(e *TraceEvent) string {
		e.Severity, e.SeverityName = SevInfo, "info"
		e.Action = ActionMonitor
		return "it has no value for a severity or an action the objects do not define: info and monitor"
	}
	return []recordSpec{
		length("empty record", -1),
		length("one byte short of the oldest record", TraceEventSize-1),
		length("record without the identity flags", TraceEventSize),
		length("identity flags cut in half", TraceEventSize+4),
		length("whole record of a protected process", 0),
		length("bytes after the record are ignored", TraceEventSizeWithIdentity+8),
		unknown,
	}
}

func stringRecords() []recordSpec {
	long := func(c string, n int) string { return "/" + strings.Repeat(c, n-1) }
	return []recordSpec{
		rec("open whose path was lost", TraceOpen, procFlags(traceEvtPathLate)),
		rec("open whose path was read at exit", TraceOpen, procFlags(traceEvtPathLate), file("/etc/hosts"), opened(4)),
		rec("openat2 with unreadable open_how", TraceOpen, procFlags(traceEvtArgsUnreadable), file("/var/www/a"),
			eventFlags(2)),
		rec("unlink with an empty path", TraceUnlink),
		rec("comm and lineage names without a NUL", TraceExecve, file("/bin/a"), func(e *cEvent) {
			copy(e.Comm[:], "0123456789abcdefgh")
			copy(e.ParentComm[:], "abcdefghijklmnopqr")
			copy(e.GrandparentComm[:], "ABCDEFGHIJKLMNOPQR")
		}),
		rec("filename fills the field", TraceExecve, file(long("f", 256))),
		rec("arguments fill the field", TraceExecve, file("/bin/a"), argv("a\x00"+long("g", 1022))),
		rec("arguments with runs of NUL", TraceExecve, file("/bin/a"),
			argv("\x00\x00first\x00\x00\x00second\x00\x00")),
		rec("bytes that are not UTF-8", TraceExecve, file("/tmp/\xff\xfe"), argv("a\x80b\x00\xc3"),
			func(e *cEvent) { copy(e.Comm[:], "\xf0\x28sh\x00\x00\x00\x00") }),
		rec("comm cut inside a character", TraceClone, func(e *cEvent) {
			copy(e.Comm[:], "proses-pekerja\xe2\x82")
		}),
		rec("stale filename on an event without one", TraceSetuid, file("/etc/shadow"), detail(33)),
		rec("IPv4 peer of a mapped IPv6 address", TraceConnect, peer("::ffff:192.0.2.7", 8443)),
		rec("unspecified IPv6 address", TraceConnect, peer("::", 80)),
		rec("unspecified IPv4 address", TraceConnect, peer("0.0.0.0", 80)),
		rec("unknown address family", TraceConnect, peer("192.0.2.1", 80), func(e *cEvent) { e.AddrFamily = 16 }),
		rec("connect without a port", TraceConnect, peer("192.0.2.1", 0)),
		rec("bind to a port on no address", TraceBind, func(e *cEvent) { e.Port = 80 }),
	}
}

func outcomeRecords() []recordSpec {
	denied := func(name string, ret int64) recordSpec {
		return rec(name, TraceOpen, file("/root/.ssh/id_rsa"), eventFlags(1), opened(ret))
	}
	killed := func(name string, edits ...edit) recordSpec {
		return rec(name, TraceExecve, append(edits, file("/tmp/x"), verdict(ActionKill, 12))...)
	}
	return []recordSpec{
		denied("open failed with ENOENT", -2),
		denied("open failed with EACCES", -13),
		denied("open failed with EPERM", -1),
		denied("open failed outside the errno range", -5000),
		rec("open result not recorded", TraceOpen, file("/etc/hosts"), result(-2)),
		rec("exec_exit failure", TraceExecExit, result(-13)),
		rec("connect_exit success", TraceConnExit, result(0)),
		killed("kill with no signal attempted"),
		killed("kill accepted", signalled(0)),
		killed("kill signal failed", signalled(-3)),
		rec("alert keeps no signal outcome", TraceExecve, file("/tmp/x"), verdict(ActionAlert, 3), signalled(-3)),
		rec("simulate", TraceExecve, file("/tmp/x"), verdict(ActionSimulate, 4)),
	}
}

func pathRecords() []recordSpec {
	relative := func(name string, event uint32, cwd string, edits ...edit) recordSpec {
		s := rec(name, event, edits...)
		s.cwd = cwd
		return s
	}
	dirfds := func(name string, fds map[uint32]string, edits ...edit) recordSpec {
		s := relative(name, TraceRename, "/home/u", append(edits, procFlags(traceEvtDirfds))...)
		s.fds = fds
		return s
	}
	atFd := func(name, target string) recordSpec {
		s := relative(name, TraceOpen, "/home/u", file("shadow"), detail(7))
		if target != "" {
			s.fds = map[uint32]string{7: target}
		}
		return s
	}
	both := func(oldFd, newFd uint32) edit { return func(e *cEvent) { e.Detail, e.Aux = oldFd, newFd } }
	return []recordSpec{
		rec("doubled slash", TraceOpen, file("/etc//shadow")),
		rec("write of passwd through dot segments", TraceOpen, file("/tmp/../etc/./passwd"), eventFlags(1)),
		rec("truncating open of a sudoers drop-in", TraceOpen, file("/etc/sudoers.d/x"), eventFlags(0o1000)),
		rec("write under /proc", TraceOpen, file("/proc/sys/kernel/core_pattern"), eventFlags(1)),
		rec("higher kernel severity is kept", TraceOpen, severity(SevCritical), file("/etc/shadow")),
		relative("relative to the working directory", TraceOpen, "/etc", file("shadow")),
		relative("relative climbing out", TraceUnlink, "/var/www/html", file("../../../etc/passwd")),
		relative("relative rename", TraceRename, "/home/u", file("a"), argv("sub/b")),
		rec("working directory gone", TraceOpen, file("shadow")),
		rec("working directory gone, passwd write", TraceOpen, file("../passwd"), eventFlags(2)),
		rec("working directory gone, passwd read", TraceOpen, file("../passwd")),
		atFd("relative to a directory descriptor", "/etc"),
		atFd("descriptor is not a path", "socket:[123]"),
		atFd("descriptor is a deleted directory", "/etc (deleted)"),
		atFd("descriptor already closed", ""),
		dirfds("rename between two descriptors", map[uint32]string{7: "/srv", 8: "/tmp"}, file("a"), argv("b"),
			both(7, 8)),
		dirfds("rename with one closed descriptor", map[uint32]string{8: "/tmp"}, file("a"), argv("b"), both(7, 8)),
		dirfds("rename from the working directory", map[uint32]string{8: "/tmp"}, file("a"), argv("b"),
			both(atFDCWDDetail, 8)),
		relative("relative exec is left alone", TraceExecve, "/opt", file("./run")),
	}
}
