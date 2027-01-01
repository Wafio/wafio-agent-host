//go:build linux

package ebpf

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// The program of a process
//
// The kernel records in every event which file the process ran. A name for that
// file is read from /proc later, when the process may run another one or be gone,
// so a name counts only once a check has found that very file under it. The ring
// readers read one link for a file they have not seen a process run; the checks,
// which can wait for a file system, run beside them. A check also says whether the
// host has the file under that name where only root can change it (trustedWalk).
// That counts only for a process in the host's mount namespace: in one of its own
// the same file can be loaded with other libraries mounted over the real ones.

const (
	programMaxProcesses = 4096
	programMaxNames     = 1024
	programMaxChecks    = 64
	// programMaxDeviceChecks leaves room for other programs when a file system does
	// not answer.
	programMaxDeviceChecks = programMaxChecks / 2
	// programRecheck is how long an answer is used before the next event of the
	// program has it checked again: a delete, a rename or a new mode or owner of a
	// directory changes it without changing the file, and a check that found nothing
	// may find the file in another process.
	programRecheck = 2 * time.Second
)

type programProcess struct {
	pid   uint32
	start uint64
}

// programRun is what a process ran at its last event.
type programRun struct {
	image   protectedImageKey
	mntNS   uint32
	program *Program
	exec    string // the file of the exec that led to program, "" when it is not known
	since   uint64 // when program was first seen to run here, CLOCK_MONOTONIC
	comm    string // of the last event
	// attempts are the execs that have not returned, one for a thread. One that succeeds
	// returns under the number of the process, whichever thread it was, after those of the
	// other threads have failed: with more than one here, which file it ran is not known.
	attempts []execAttempt
}

type execAttempt struct {
	tid  uint32
	file string // "" when it is not known
}

// maxExecAttempts bounds the attempts kept of a process. One more counts for all others, and
// stays until an exec succeeds.
const maxExecAttempts = 8

func (r *programRun) attempt(tid uint32, file string) {
	i := slices.IndexFunc(r.attempts, func(a execAttempt) bool { return a.tid == tid })
	switch {
	case i >= 0:
		r.attempts[i].file = file
	case len(r.attempts) < maxExecAttempts:
		r.attempts = append(r.attempts, execAttempt{tid, file})
	case len(r.attempts) == maxExecAttempts:
		r.attempts = append(r.attempts, execAttempt{})
	}
}

// started is the file of the exec that succeeded, "" when it cannot be told.
func (r *programRun) started() string {
	if len(r.attempts) != 1 {
		return ""
	}
	return r.attempts[0].file
}

// failed ends the attempt of a thread and returns its file.
func (r *programRun) failed(tid uint32) string {
	i := slices.IndexFunc(r.attempts, func(a execAttempt) bool { return a.tid == tid })
	if i < 0 {
		return ""
	}
	file := r.attempts[i].file
	r.attempts = slices.Delete(r.attempts, i, i+1)
	return file
}

// programFile is a file in one mount namespace, as the kernel records them.
type programFile struct {
	image protectedImageKey
	mntNS uint32
}

type programName struct {
	programFile
	link, exec string
}

// programCache is the ring readers' knowledge of programs. Its zero value is ready.
type programCache struct {
	mu        sync.Mutex
	processes map[programProcess]programRun
	starts    map[uint32]uint64 // the start of the process last seen under each number
	names     map[programName]*Program
	hostPaths map[protectedImageKey]string // where a file with one name was last found on the host
	confirmed map[programFile]string       // the name a file with one name was last shown to have
	checks    int                          // running now
	onDevice  map[uint32]int               // of those, for the files of a device
}

// of is the program of the process of evt, which ran the file image in the mount
// namespace mntNS. It reads one /proc link when it has not seen this process run
// that file there, none otherwise, and waits for nothing. procRoot is where the
// checks find /proc.
func (c *programCache) of(procRoot string, evt *TraceEvent, image protectedImageKey, mntNS uint32) *Program {
	id := programProcess{evt.PID, evt.ProcessStartNs}
	c.mu.Lock()
	defer c.mu.Unlock()
	run := c.processes[id]
	if image == (protectedImageKey{}) {
		// A process that exits has no memory map left: it ran what it ran last. Its first thread
		// also exits when another one starts a program, which has not returned then.
		if evt.EventType == TraceExit && evt.TID == evt.PID && len(run.attempts) == 0 {
			delete(c.processes, id)
		}
		c.check(procRoot, evt, run.program)
		return run.program
	}
	// Hard links are one file, so an exec can change the name and not the image.
	replaced := evt.EventType == TraceExecExit && evt.RetVal == 0
	if run.program == nil && !replaced {
		run = c.inherited(evt, image, mntNS)
	}
	if run.program == nil || run.image != image || run.mntNS != mntNS || replaced {
		run.image, run.mntNS, run.exec, run.since = image, mntNS, run.started(), evt.MonotonicNs
		run.program = c.named(evt.PID, image, mntNS, run.exec)
	}
	c.check(procRoot, evt, run.program)
	program := run.program
	switch {
	case isExecEventType(evt.EventType):
		run.attempt(evt.TID, execFile(evt))
	case replaced:
		run.attempts = nil
		if run.exec != "" {
			program = ReturnedProgram(program, run.exec)
		}
	case evt.EventType == TraceExecExit:
		if asked := run.failed(evt.TID); asked != "" {
			program = ReturnedProgram(program, asked)
		}
	}
	if c.processes == nil {
		c.processes = make(map[programProcess]programRun)
	}
	if _, known := c.processes[id]; !known {
		trimTo(c.processes, programMaxProcesses)
		if c.starts == nil {
			c.starts = make(map[uint32]uint64)
		}
		trimTo(c.starts, programMaxProcesses)
		c.starts[id.pid] = id.start
	}
	run.comm = evt.Comm
	c.processes[id] = run
	return program
}

// inherited is the run of a process that was not seen before and still runs what its parent does:
// the program of the parent, which has run it since before it made the process. Many processes end
// before their link can be read. An empty run otherwise, also for a parent that did not make the
// process: the comm of one is that of the thread that made it.
func (c *programCache) inherited(evt *TraceEvent, image protectedImageKey, mntNS uint32) programRun {
	parent := c.processes[programProcess{evt.PPID, c.starts[evt.PPID]}]
	if parent.program == nil || parent.image != image || parent.mntNS != mntNS || parent.comm != evt.Comm {
		return programRun{}
	}
	if made, ok := monotonicStart(evt.ProcessStartNs); !ok || made <= parent.since {
		return programRun{}
	}
	if answer, pending := parent.program.Answer(); !pending && answer.Path == "" {
		return programRun{} // its own link may say more
	}
	parent.attempts = nil
	return parent
}

// named is the Program of the file image for a process whose link has a name and whose last
// exec named a file, "" for what is not known. Processes of one mount namespace share it, so a
// name is checked once and not once for each of them.
func (c *programCache) named(pid uint32, image protectedImageKey, mntNS uint32, exec string) *Program {
	link, err := procExeFn(pid)
	if err != nil {
		link = ""
	}
	key := programName{programFile{image, mntNS}, link, exec}
	p := c.names[key]
	if p == nil {
		p = &Program{image: image, mntNS: mntNS, link: link, exec: exec}
		if c.names == nil {
			c.names = make(map[programName]*Program)
		}
		trimTo(c.names, programMaxNames)
		c.names[key] = p
	}
	return p
}

// check looks for the file of p, which the process of evt runs, beside the caller, unless its
// answer is recent.
// With too many checks running it does not, and the next event asks again.
func (c *programCache) check(procRoot string, evt *TraceEvent, p *Program) {
	if p == nil || p.checking || time.Since(p.checked) <= programRecheck {
		return
	}
	p.stale.Store(true) // until then the host is not said to hold it
	if c.checks >= programMaxChecks || c.onDevice[p.image.Dev] >= programMaxDeviceChecks {
		return
	}
	p.checking = true
	c.checks++
	if c.onDevice == nil {
		c.onDevice = make(map[uint32]int)
	}
	c.onDevice[p.image.Dev]++
	seen, pid, parent := c.hostPaths[p.image], evt.PID, evt.PPID
	go func() {
		path, found, rootOnly, linked := findProgram(procRoot, pid, parent, p, seen)
		// A name another process of this mount namespace was shown to run the file under holds
		// too: a server's child often runs its next program before it can be read.
		path = c.remember(programFile{p.image, p.mntNS}, path, linked)
		hostNS := p.mntNS != 0 && p.mntNS == mountNS(procRoot, 1)
		answer := programAnswer(path, rootOnly && hostNS)
		if old := p.answer.Load(); path == "" && old != nil {
			// The name found before stays; whether the host holds it is not known.
			answer = ProgramAnswer{Path: old.Path}
		}
		p.answer.Store(&answer)
		p.stale.Store(false)
		c.mu.Lock()
		defer c.mu.Unlock()
		p.checking, p.checked = false, time.Now()
		c.checks--
		if c.onDevice[p.image.Dev]--; c.onDevice[p.image.Dev] == 0 {
			delete(c.onDevice, p.image.Dev)
		}
		if found && !linked {
			if c.hostPaths == nil {
				c.hostPaths = make(map[protectedImageKey]string)
			}
			trimTo(c.hostPaths, programMaxNames)
			c.hostPaths[p.image] = path
		}
	}()
}

// remember keeps path as the name of file and returns it; without one, the name kept before. Of a
// file with hard links none is kept: which of them another process ran is not known.
func (c *programCache) remember(file programFile, path string, linked bool) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case path == "":
		return c.confirmed[file]
	case linked:
		return path
	}
	if c.confirmed == nil {
		c.confirmed = make(map[programFile]string)
	}
	trimTo(c.confirmed, programMaxNames)
	c.confirmed[file] = path
	return path
}

// mountNS is the number of the mount namespace of pid, 0 when it cannot be read.
func mountNS(procRoot string, pid uint32) uint32 {
	link, err := os.Readlink(filepath.Join(procDir(procRoot, pid), "ns", "mnt"))
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "mnt:["), "]"), 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// last is the program of the last event of a process.
func (c *programCache) last(pid uint32, start uint64) *Program {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.processes[programProcess{pid, start}].program
}

// execFile is the absolute path of the file an exec event names, "" when it has none. A ".."
// after a name stays: that name can be a link, and then the text does not say where it leads.
func execFile(evt *TraceEvent) string {
	dir, parts := "/", pathParts(evt.Filename)
	if !filepath.IsAbs(evt.Filename) {
		dir = evt.Cwd // no link in it
	}
	if len(parts) == 0 || dir == "" {
		return ""
	}
	for ; len(parts) > 1 && parts[0] == ".."; parts = parts[1:] {
		dir = filepath.Dir(dir)
	}
	return strings.TrimSuffix(dir, "/") + "/" + strings.Join(parts, "/")
}

// findProgram names the file of p, "" when no name can be shown to be its name.
// found says that the host has that file at path, rootOnly that only root can
// change it there, linked that the file has hard links, so other names too. All hold
// however the name was got, as the file is compared with what the kernel recorded.
// pid is a process that ran it, parent the one that made that, and seen where the host had the
// file before.
func findProgram(procRoot string, pid, parent uint32, p *Program, seen string) (path string, found, rootOnly, linked bool) {
	image, link, exec := p.image, p.link, p.exec
	// inside is the name in the mount namespace of the process, as in a container. A process that
	// is gone has no root any more, and its parent can have the same.
	inside := func() (string, bool) {
		for _, of := range []uint32{pid, parent} {
			if of != pid && (p.mntNS == 0 || mountNS(procRoot, of) != p.mntNS) {
				continue
			}
			if path, found, _, linked := startedProgram(procRoot, of, exec, image); found {
				return path, linked
			}
		}
		return "", false
	}
	// The exec comes first: by the time a link is read, the process can run another hard link
	// of the same file.
	if path, found, rootOnly, linked = startedProgram(procRoot, 1, exec, image); found {
		return path, found, rootOnly, linked
	}
	if path, found, rootOnly, linked = rootProgram(procRoot, 1, link, image); !found {
		// A process that still runs the file names it: in a container, or deleted.
		exe := filepath.Join(procDir(procRoot, pid), "exe")
		now, err := os.Readlink(exe)
		if err == nil {
			var runs bool
			runs, linked = runsProgram(procRoot, pid, image)
			if again, err := os.Readlink(exe); !runs || err != nil || again != now {
				now = ""
			}
		}
		if now == "" {
			if path, linked = inside(); path != "" {
				return path, false, false, linked
			}
			return rootProgram(procRoot, 1, seen, image)
		}
		if path, found, rootOnly, _ = rootProgram(procRoot, 1, now, image); !found {
			path = now
		}
	}
	if linked && exec != "" && filepath.Base(path) != filepath.Base(exec) {
		// The name can be that of its next program. Its own is told by its root, or not at all.
		path, _ = inside()
		return path, false, false, true
	}
	return path, found, rootOnly, linked
}

// startedProgram is rootProgram for the file of an exec: that file, or the interpreter of the
// script it is, which can be a script too.
func startedProgram(procRoot string, rootOf uint32, exec string, image protectedImageKey) (path string, found, rootOnly, linked bool) {
	for range 6 { // the kernel follows five
		if path, found, rootOnly, linked = rootProgram(procRoot, rootOf, exec, image); found {
			return path, found, rootOnly, linked
		}
		if exec = interpreterOf(procRoot, rootOf, exec); exec == "" {
			break
		}
	}
	return "", false, false, false
}

// interpreterOf is the program that the script at name, inside the root of the process rootOf,
// asks for in its first line, "" for any other file.
func interpreterOf(procRoot string, rootOf uint32, name string) string {
	if !filepath.IsAbs(name) {
		return ""
	}
	root, err := unix.Open(filepath.Join(procDir(procRoot, rootOf), "root"), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = unix.Close(root) }() // nothing was written
	fd, _, _, _, err := walkInRoot(root, name)
	if err != nil {
		return ""
	}
	defer func() { _ = unix.Close(fd) }() // nothing was written
	// Only what an exec could run is read: an exec can name a device or a FIFO, and a file such as
	// /proc/kmsg, where a read takes something away or waits. Those have no size.
	// Without blocking: a lease on the file fails the open instead of holding it.
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 || st.Size == 0 {
		return ""
	}
	file, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(fd), os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	head := make([]byte, 256) // as far as the kernel reads it (BINPRM_BUF_SIZE)
	n, _ := file.Read(head)
	line, ok := strings.CutPrefix(string(head[:n]), "#!")
	line, _, _ = strings.Cut(line, "\n")
	if words := strings.Fields(line); ok && len(words) > 0 {
		return words[0]
	}
	return ""
}

// runsProgram reports whether pid runs the file image now, and whether that has hard links.
func runsProgram(procRoot string, pid uint32, image protectedImageKey) (runs, linked bool) {
	dir := procDir(procRoot, pid)
	fd, err := unix.Open(filepath.Join(dir, "exe"), unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, false
	}
	defer func() { _ = unix.Close(fd) }() // nothing was written
	return sameProgram(fd, image, filepath.Join(dir, "mountinfo"))
}

// rootProgram looks name up inside the root of the process rootOf, symlinks included, and returns
// the path of the file there when it is the file image: in the root of PID 1, or as the mount
// namespace of the process has it, which for a process in a chroot is not the path it used.
// rootOnly: root's alone are the file and every directory on the way of that path. Others can
// change the link that led there, as in a Python venv, and not the file. linked: the file has
// hard links.
func rootProgram(procRoot string, rootOf uint32, name string, image protectedImageKey) (path string, found, rootOnly, linked bool) {
	if !filepath.IsAbs(name) {
		return "", false, false, false
	}
	root, err := unix.Open(filepath.Join(procDir(procRoot, rootOf), "root"), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", false, false, false
	}
	defer func() { _ = unix.Close(root) }() // nothing was written
	fd, path, _, rootOnly, err := walkInRoot(root, name)
	if err != nil {
		return "", false, false, false
	}
	defer func() { _ = unix.Close(fd) }() // nothing was written
	if found, linked = sameProgram(fd, image, filepath.Join(procDir(procRoot, rootOf), "mountinfo")); !found {
		return "", false, false, false
	}
	if rootOf != 1 {
		if path, err = os.Readlink("/proc/self/fd/" + strconv.Itoa(fd)); err != nil {
			return "", false, false, false
		}
	}
	return path, true, rootOnly, linked
}

// sameProgram reports whether the file of the descriptor is the one the kernel
// recorded: inode and superblock, and the generation where both tell one, which
// sets a reused inode number apart. mountinfo is that of the mount namespace the
// file was found in. linked: the file has hard links.
func sameProgram(fd int, image protectedImageKey, mountinfo string) (same, linked bool) {
	// What the kernel has cached is enough, and a remote file system is not asked.
	var st unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_STATX_DONT_SYNC, imageStatxMask|unix.STATX_NLINK, &st) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFREG || st.Ino != image.Ino {
		return false, false
	}
	if st.Dev_major<<20|st.Dev_minor != image.Dev {
		// btrfs and overlayfs can report another device: the mount has the superblock's.
		// shortcut: the table is read for each such check; keep it for programRecheck if
		// a btrfs host with thousands of mounts shows the agent spending its time here.
		if mounts, ok := readMounts(mountinfo); !ok || mounts[st.Mnt_id].dev != image.Dev {
			return false, false
		}
	}
	// Only a regular file with the right inode is opened for reading: an exec can
	// name a device or a FIFO.
	file, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return false, false
	}
	defer func() { _ = unix.Close(file) }() // not open for writing: no data to flush
	gen, err := unix.IoctlGetUint32(file, fsIocGetVersion)
	return err != nil || gen == 0 || image.Gen == 0 || gen == image.Gen, st.Nlink > 1
}
