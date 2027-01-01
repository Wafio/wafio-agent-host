package ebpf

import (
	"strings"
	"sync/atomic"
	"time"
)

// maxProgramPath is the longest exe_path an event carries.
const maxProgramPath = 512

// ProgramAnswer is what a trace event says of the program of its process, under the
// names the control plane reads.
type ProgramAnswer struct {
	// Path: the program as /proc/<pid>/exe names it, in the mount namespace of the process.
	Path string `json:"exe_path,omitempty"`
	// OnHost: the program is the file at Path on the host, only root can change it
	// or a folder on the way, and the process is in the host's mount namespace.
	OnHost bool `json:"exe_on_host,omitempty"`
}

// Program is one file that processes run, under one name. Events share it, and a check
// beside the ring readers fills its answer.
type Program struct {
	answer atomic.Pointer[ProgramAnswer]
	stale  atomic.Bool // answer is old and being checked again

	// Of an exec_exit: the program it now runs, and the path its exec named.
	shared *Program
	asked  string

	image protectedImageKey // the file, as the kernel recorded it in the events
	mntNS uint32            // the mount namespace of the processes, recorded too
	link  string            // what /proc/<pid>/exe said, "" when the process was gone
	exec  string            // the file of the exec that led here, "" when none was seen

	// Guarded by programCache.mu.
	checking bool
	checked  time.Time
}

// KnownProgram is a Program whose answer is already there.
func KnownProgram(path string, onHost bool) *Program {
	p := &Program{}
	p.answer.Store(&ProgramAnswer{Path: path, OnHost: onHost})
	return p
}

// Answer is what is known now; pending until a first check has finished, and while
// an old answer is checked again, when it keeps its path only. A nil Program knows
// nothing and waits for nothing.
func (p *Program) Answer() (answer ProgramAnswer, pending bool) {
	if p != nil && p.shared != nil {
		p = p.shared
	}
	if p == nil {
		return ProgramAnswer{}, false
	}
	a := p.answer.Load()
	switch {
	case a == nil:
		return ProgramAnswer{}, true
	case p.stale.Load():
		return ProgramAnswer{Path: a.Path}, true
	}
	return *a, false
}

// Await waits until a first check has finished, for no longer than until.
func (p *Program) Await(until time.Time) {
	if p != nil && p.shared != nil {
		p = p.shared
	}
	for p != nil && p.answer.Load() == nil && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
}

// ReturnedProgram is program as an exec_exit event carries it: with the path its exec named.
func ReturnedProgram(program *Program, asked string) *Program {
	return &Program{shared: program, asked: asked}
}

// AskedPath is the absolute path the exec of an exec_exit event named, "" on other events and
// when it is not known. For a script or a link it is not the file that runs.
func (p *Program) AskedPath() string {
	if p == nil {
		return ""
	}
	return p.asked
}

// programAnswer is the answer for a path: a long one keeps its start and its end
// behind a mark, so that it cannot be taken for a path and is on no host.
func programAnswer(path string, onHost bool) ProgramAnswer {
	if len(path) <= maxProgramPath {
		return ProgramAnswer{Path: path, OnHost: onHost}
	}
	const mark, gap, head = "[cut]", "...", maxProgramPath / 4
	tail := maxProgramPath - len(mark) - head - len(gap)
	return ProgramAnswer{Path: mark + strings.ToValidUTF8(path[:head], "") + gap +
		strings.ToValidUTF8(path[len(path)-tail:], "")}
}

// trimTo makes room for one entry in a map of at most most, dropping whichever the
// map gives first.
func trimTo[K comparable, V any](m map[K]V, most int) {
	for k := range m {
		if len(m) < most {
			return
		}
		delete(m, k)
	}
}
