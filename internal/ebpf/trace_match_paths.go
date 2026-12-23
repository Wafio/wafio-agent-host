package ebpf

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Matches that are not certain enough to kill on. match_filename reads
// Filename as the agent cleaned or resolved it, and these are tried besides:
// a rename destination, a procfs alias, a path whose directory is not known,
// and a path or address the kernel could not read. A policy that matches only
// here records an alert; a Kill policy does not kill on it.

// matchUncertain reports whether p may match evt in one of those ways.
func (pe *PolicyEngine) matchUncertain(p *EnforcementPolicy, evt TraceEvent) bool {
	return pe.matchOtherPath(p, evt) || pe.matchUnread(p, evt)
}

// matchOtherPath tries the other paths a file or exec event may name.
func (pe *PolicyEngine) matchOtherPath(p *EnforcementPolicy, evt TraceEvent) bool {
	if !isFileEventType(evt.EventType) && !isExecEventType(evt.EventType) {
		return false
	}
	// Most events name one certain path: nothing to build for them.
	if evt.EventType != TraceRename && !evt.PathUnresolved && !strings.HasPrefix(evt.Filename, "/proc/") {
		return false
	}
	for _, other := range otherPaths(&evt, matchTerms(p.MatchFilename)) {
		e := evt
		e.Filename = other
		if e.EventType == TraceOpen {
			e.Severity = max(e.Severity, sensitiveOpenSeverity(other, e.Flags))
		}
		if pe.matchPolicy(p, e) {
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

// otherPaths lists the paths besides evt.Filename that the event may name.
// terms are the lower-cased match_filename terms of the policy asking.
func otherPaths(evt *TraceEvent, terms []string) []string {
	names := []string{evt.Filename}
	var out []string
	if evt.EventType == TraceRename && evt.Args != "" {
		names, out = append(names, evt.Args), append(out, evt.Args)
	}
	for _, name := range names {
		alias, tail := procAlias(name, evt.PID)
		if alias != "" {
			out = append(out, alias)
		}
		if tail == "" && evt.PathUnresolved {
			tail = uncertainTail(name)
		}
		if tail != "" {
			out = append(out, underSomeDir(strings.ToLower(tail), terms)...)
		}
	}
	return out
}

// procAlias reads a path through the process's own procfs links: whole is the
// same file named without them (through root), tail the part below a directory
// only the process knows (its cwd or one of its descriptors).
func procAlias(name string, pid uint32) (whole, tail string) {
	rest, ok := strings.CutPrefix(name, "/proc/")
	if !ok {
		return "", ""
	}
	who, rest, _ := strings.Cut(rest, "/")
	if who != "self" && who != "thread-self" && who != strconv.FormatUint(uint64(pid), 10) {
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

// dotDotThroughLink reports whether a ".." in the absolute path p steps back
// from a component that is a symlink, or that cannot be looked at: cleaning p
// as text may then name another file than the kernel opened.
func dotDotThroughLink(pid uint32, p string) bool {
	if !strings.Contains(p, "..") {
		return false
	}
	root := "/proc/" + strconv.FormatUint(uint64(pid), 10) + "/root"
	if _, err := os.Stat(root); err != nil {
		root = "/" // the process is gone: its root was most likely the host's
	}
	cur := "/"
	for _, c := range strings.Split(p, "/") {
		switch c {
		case "", ".":
		case "..":
			if cur == "/" {
				continue
			}
			if fi, err := os.Lstat(root + cur); err != nil || fi.Mode()&os.ModeSymlink != 0 {
				return true
			}
			cur = filepath.Dir(cur)
		default:
			cur = filepath.Join(cur, c)
		}
	}
	return false
}
