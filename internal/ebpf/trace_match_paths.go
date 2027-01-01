package ebpf

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// What a policy with full coverage matches besides. A Kill policy kills on a call
// that is certain and on another name of the same file: the file an open reached, a
// rename destination, a path through the process's own /proc root, a relative exec path
// below the directory the kernel recorded. It records an alert for the calls in
// alertOnlyCalls, for an event marked traceEvtDetectOnly and for what is not
// certain: a path whose directory is not known or that steps back with "..", the
// text of a symlink, a relative exec path without a recorded directory, a path or
// address the kernel could not read, and a file it has no path of.

// alertOnlyCalls are the calls that no Kill policy kills for: ordinary programs make
// them (JVM, PHP, inetd), tkill names a thread that can be the caller's own, and a file
// that the kernel opened by itself is no act of the program: a fanotify event brings one
// to its reader, often a virus scanner.
var alertOnlyCalls = []uint32{traceCallDup2, traceCallMmap, traceCallTkill, traceCallABI32, traceCallUnasked}

// fullCoverage reports whether p chose full coverage; any other value is standard.
func fullCoverage(p *EnforcementPolicy) bool {
	return p.EnforcementCoverage == hostpolicy.EnforcementCoverageFull
}

// fullReading is one event as the policies with full coverage read it.
type fullReading struct {
	evt      *TraceEvent
	tried    bool     // evt is also what every policy sees, so p did not match it
	certain  bool     // a match on evt may kill
	names    []string // other names of the same file, as certain
	ran      string   // the joined path of a relative exec, "" when not known
	nameless bool     // the path of the file is not known
}

func readFully(evt, standard *TraceEvent, marks recordMarks) *fullReading {
	call := marks.flags >> traceEvtCallShift
	exec, recorded := isExecEventType(evt.EventType), marks.flags&traceEvtDir != 0
	f := &fullReading{evt: evt, tried: evt == standard, nameless: marks.flags&traceEvtNameless != 0}
	if evt.EventType == TraceOpen && marks.file != "" {
		f.names = append(f.names, marks.file)
	}
	if exec && recorded {
		f.ran = filepath.Join(evt.Cwd, evt.Filename)
	} else if exec {
		f.ran = ranPath(*evt)
	}
	alertOnly := slices.Contains(alertOnlyCalls, call) || marks.flags&traceEvtDetectOnly != 0
	if evt.PathUnresolved || alertOnly || climbs(evt) {
		return f
	}
	f.certain = call != traceCallSymlink // its Filename is only the text of the link
	names := [3]string{evt.Filename}
	switch {
	case call == traceCallSymlink:
		names[0], names[1] = "", evt.Args
	case evt.EventType == TraceRename && marks.flags&traceEvtArgsCut == 0:
		names[1] = evt.Args
	case exec && recorded:
		names[1] = f.ran
	}
	for i, name := range names {
		if name == "" {
			continue
		}
		if i > 0 {
			f.names = append(f.names, name)
		}
		if isFileEventType(evt.EventType) || exec {
			if alias, _ := procAlias(name, evt.PID); alias != "" {
				f.names = append(f.names, alias)
			}
		}
	}
	return f
}

// matchFull reports whether p, a policy with full coverage, matches the event, and
// whether a Kill policy may kill for it.
func (pe *PolicyEngine) matchFull(p *EnforcementPolicy, f *fullReading) (matched, certain bool) {
	asItIs := !f.tried && pe.matchPolicy(p, *f.evt)
	if asItIs && f.certain || slices.ContainsFunc(f.names, func(name string) bool { return pe.matchNamed(p, *f.evt, name) }) {
		return true, true
	}
	return asItIs || pe.matchOtherPath(p, *f.evt, f.ran) || pe.matchUnread(p, *f.evt, f.nameless), false
}

// matchNamed matches p against evt with name in the place of its path.
func (pe *PolicyEngine) matchNamed(p *EnforcementPolicy, evt TraceEvent, name string) bool {
	if name == "" {
		return false
	}
	evt.Filename = name
	if evt.EventType == TraceOpen {
		evt.Severity = max(evt.Severity, sensitiveOpenSeverity(name, evt.Flags))
	}
	return pe.matchPolicy(p, evt)
}

// climbs reports whether a path of the event was written with a "..", which may step
// back over a symlink: the cleaned path may name another file than the kernel acted
// on. Description holds the paths as the process wrote them, and after an exec path
// its arguments.
func climbs(evt *TraceEvent) bool {
	exec := isExecEventType(evt.EventType)
	if !exec && !isFileEventType(evt.EventType) {
		return false
	}
	written := evt.Description
	if exec && evt.Args != "" {
		written, _, _ = strings.Cut(written, " "+evt.Args)
	}
	return strings.Contains(written, "/../")
}

// ranPath is a relative exec path joined to the directory of the event, where
// the process runs the file at that path; "" where that is not known. A script
// has none: the process runs its interpreter.
func ranPath(evt TraceEvent) string {
	if !isExecEventType(evt.EventType) || evt.Cwd == "" || evt.Filename == "" || filepath.IsAbs(evt.Filename) {
		return ""
	}
	path := filepath.Join(evt.Cwd, evt.Filename)
	if image, err := procExeFn(evt.PID); err != nil || image != path {
		return ""
	}
	return path
}

// matchOtherPath tries the other paths a file or exec event may name.
func (pe *PolicyEngine) matchOtherPath(p *EnforcementPolicy, evt TraceEvent, ran string) bool {
	exec := isExecEventType(evt.EventType)
	if !exec && !isFileEventType(evt.EventType) {
		return false
	}
	// Only an open changes more than its path: its severity follows the path.
	if p.MatchFilename == "" && evt.EventType != TraceOpen {
		return false
	}
	climbed := climbs(&evt)
	relativeExec := exec && evt.Filename != "" && !filepath.IsAbs(evt.Filename)
	// Most events name one certain path: nothing to build for them.
	if evt.EventType != TraceRename && !evt.PathUnresolved && !climbed && !relativeExec && !strings.HasPrefix(evt.Filename, "/proc/") {
		return false
	}
	matches := func(other string) bool { return pe.matchNamed(p, evt, other) }
	if matches(ran) {
		return true
	}
	names := [2]string{evt.Filename}
	if evt.EventType == TraceRename {
		if names[1] = evt.Args; matches(evt.Args) {
			return true
		}
	}
	for _, name := range names {
		if name == "" {
			continue
		}
		alias, tail := procAlias(name, evt.PID)
		if matches(alias) {
			return true
		}
		if tail == "" && (evt.PathUnresolved || climbed && filepath.IsAbs(name) || relativeExec && ran == "") {
			tail = uncertainTail(name)
		}
		if tail == "" {
			continue
		}
		// Most names are in no term: do not split the terms for those.
		tail = strings.ToLower(tail)
		if strings.Contains(strings.ToLower(p.MatchFilename), tail) && slices.ContainsFunc(underSomeDir(tail, matchTerms(p.MatchFilename)), matches) {
			return true
		}
	}
	return false
}

// matchUnread reports whether p may match an event whose path or address the
// kernel could not read, or an open of a nameless file: every other condition holds. A
// file or exec event that has its path lacks something else and is matched as it is, and
// an unread open is marked for its flags, not its path.
func (pe *PolicyEngine) matchUnread(p *EnforcementPolicy, evt TraceEvent, nameless bool) bool {
	if !nameless && (!evt.ArgsUnreadable || evt.EventType == TraceOpen) {
		return false
	}
	if !nameless && evt.Filename != "" && (isExecEventType(evt.EventType) || isFileEventType(evt.EventType)) {
		return false
	}
	q := *p
	switch {
	case isExecEventType(evt.EventType):
		q.MatchFilename, q.MatchComm = "", "" // match_comm also reads the path
	case isFileEventType(evt.EventType):
		q.MatchFilename = ""
	default:
		q.MatchDestIP, q.MatchDestPort = "", ""
	}
	if q.MatchFilename == p.MatchFilename && q.MatchComm == p.MatchComm &&
		q.MatchDestIP == p.MatchDestIP && q.MatchDestPort == p.MatchDestPort {
		return false
	}
	evt.Severity = max(evt.Severity, SevMedium)
	return pe.matchPolicy(&q, evt)
}

func isExecEventType(t uint32) bool { return t == TraceExecve || t == TraceExecveat }

// procAlias reads a path through the process's own procfs links: whole is the
// same file named without them (through root), tail the part below a directory
// only the process knows (its cwd or one of its descriptors).
func procAlias(name string, pid uint32) (whole, tail string) {
	rest, ok := strings.CutPrefix(name, "/proc/")
	if !ok {
		return "", ""
	}
	who, rest, _ := strings.Cut(rest, "/")
	var own [10]byte // on the stack: this runs for every /proc path
	if who != "self" && who != "thread-self" && who != string(strconv.AppendUint(own[:0], uint64(pid), 10)) {
		return "", ""
	}
	link, rest, _ := strings.Cut(rest, "/")
	if link == "fd" {
		_, rest, _ = strings.Cut(rest, "/")
	}
	switch {
	case rest == "":
		return "", ""
	case link == "root":
		return "/" + rest, ""
	case link == "cwd" || link == "fd":
		return "", rest
	}
	return "", ""
}

// uncertainTail is the part of an unresolved path that holds wherever it is:
// a relative path without its leading "..", the last component of an
// absolute one.
func uncertainTail(name string) string {
	if filepath.IsAbs(name) {
		return filepath.Base(name)
	}
	t := filepath.Clean(name)
	for strings.HasPrefix(t, "../") {
		t = t[len("../"):]
	}
	if t == "." || t == ".." {
		return ""
	}
	return t
}

// underSomeDir returns, for each term that some parent directory of tail would
// satisfy, the path under that directory: "shadow" under "/etc/" for the term
// "/etc/shadow". Only whole components of tail count.
func underSomeDir(tail string, terms []string) []string {
	var out []string
	for _, term := range terms {
		for i := 1; i < len(term); i++ {
			if term[i-1] != '/' {
				continue
			}
			rest := strings.TrimSuffix(term[i:], "/")
			if rest != "" && (tail == rest || strings.HasPrefix(tail, rest+"/")) {
				out = append(out, term[:i]+tail)
			}
		}
	}
	return out
}
