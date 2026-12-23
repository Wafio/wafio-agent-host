package ebpf

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Matches that are not certain enough to kill on. match_filename reads
// Filename as the event carries it; for a policy with full coverage these are
// tried besides: a rename destination, a procfs alias, a relative exec path
// joined to its directory, a path whose directory is not known or that steps
// back with "..", and a path or address the kernel could not read. A policy that
// matches only here records an alert; a Kill policy does not kill on it.

// matchUncertain reports whether p may match evt in one of those ways. ran is
// ranPath(evt).
func (pe *PolicyEngine) matchUncertain(p *EnforcementPolicy, evt TraceEvent, ran string) bool {
	return pe.matchOtherPath(p, evt, ran) || pe.matchUnread(p, evt)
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
	// Description holds the paths as the process wrote them, and after an exec
	// path its arguments. A ".." in a path may step back over a symlink, so
	// the cleaned path may name another file than the kernel acted on.
	written := evt.Description
	if exec && evt.Args != "" {
		written, _, _ = strings.Cut(written, " "+evt.Args)
	}
	climbed := strings.Contains(written, "/../")
	relativeExec := exec && evt.Filename != "" && !filepath.IsAbs(evt.Filename)
	// Most events name one certain path: nothing to build for them.
	if evt.EventType != TraceRename && !evt.PathUnresolved && !climbed && !relativeExec && !strings.HasPrefix(evt.Filename, "/proc/") {
		return false
	}
	matches := func(other string) bool {
		if other == "" {
			return false
		}
		e := evt
		e.Filename = other
		if e.EventType == TraceOpen {
			e.Severity = max(e.Severity, sensitiveOpenSeverity(other, e.Flags))
		}
		return pe.matchPolicy(p, e)
	}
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
// kernel could not read: every other condition holds. A file or exec event that
// has its path lacks something else and is matched as it is, and an unread open
// is marked for its flags, not its path.
func (pe *PolicyEngine) matchUnread(p *EnforcementPolicy, evt TraceEvent) bool {
	if !evt.ArgsUnreadable || evt.EventType == TraceOpen {
		return false
	}
	if evt.Filename != "" && (isExecEventType(evt.EventType) || isFileEventType(evt.EventType)) {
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
