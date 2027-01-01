//go:build linux

package ebpf

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// programFixture is a programCache over real processes and a host root the test
// picks, counting the links the cache reads as a ring reader does.
type programFixture struct {
	t     *testing.T
	cache programCache
	proc  string // stands for /proc: a PID in it can be pointed at another process
	reads int
}

func newProgramFixture(t *testing.T, hostRoot string) *programFixture {
	f := &programFixture{t: t, proc: t.TempDir()}
	t.Cleanup(f.settle) // before the owner the walk asks for is put back
	f.link(hostRoot, "1/root")
	f.link("/proc/self/mountinfo", "1/mountinfo")
	f.link("mnt:["+strconv.Itoa(testHostNS)+"]", "1/ns/mnt")
	prev := procExeFn
	procExeFn = func(pid uint32) (string, error) {
		f.reads++
		return os.Readlink(filepath.Join(f.proc, strconv.Itoa(int(pid)), "exe"))
	}
	t.Cleanup(func() { procExeFn = prev })
	return f
}

func (f *programFixture) link(target, name string) {
	f.t.Helper()
	path := filepath.Join(f.proc, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		f.t.Fatal(err)
	}
	_ = os.Remove(path)
	if err := os.Symlink(target, path); err != nil {
		f.t.Fatal(err)
	}
}

// process makes the real process pid readable under the number as.
func (f *programFixture) process(as uint32, pid int) uint32 {
	f.link("/proc/"+strconv.Itoa(pid), strconv.Itoa(int(as)))
	return as
}

// settle waits for the checks in flight.
func (f *programFixture) settle() {
	f.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		f.cache.mu.Lock()
		running := f.cache.checks
		f.cache.mu.Unlock()
		if running == 0 {
			return
		}
		if time.Now().After(deadline) {
			f.t.Fatal("a check does not end")
		}
	}
}

// answer is what an event of the process says of its program once it was checked.
func (f *programFixture) answer(evt TraceEvent, image protectedImageKey) ProgramAnswer {
	f.t.Helper()
	if evt.TID == 0 {
		evt.TID = evt.PID
	}
	p := f.cache.of(f.proc, &evt, image, testHostNS)
	f.settle()
	answer, pending := p.Answer()
	if pending {
		f.t.Fatal("no check ran")
	}
	return answer
}

// forget has the next event of each program check it again: its last check is
// now longer ago than programRecheck.
func (f *programFixture) forget() {
	f.cache.mu.Lock()
	defer f.cache.mu.Unlock()
	for _, p := range f.cache.names {
		p.checked = time.Now().Add(-programRecheck - time.Millisecond)
	}
}

// copyShell puts a copy of /bin/sh at dir/name: a program of its own to run.
func copyShell(t *testing.T, dir, name string) string {
	t.Helper()
	code, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, code, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// imageOf is the identity the kernel records for a process that runs path.
func imageOf(t *testing.T, path string) protectedImageKey {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var st unix.Statx_t
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_MNT_ID, &st); err != nil {
		t.Fatal(err)
	}
	mounts, ok := readMounts("/proc/self/mountinfo")
	if !ok || mounts[st.Mnt_id].dev == 0 {
		t.Fatalf("no mount %d", st.Mnt_id)
	}
	gen, err := unix.IoctlGetUint32(int(file.Fd()), fsIocGetVersion)
	if err != nil {
		gen = 0
	}
	return protectedImageKey{Ino: st.Ino, Dev: mounts[st.Mnt_id].dev, Gen: gen}
}

// shell is a running copy of /bin/sh the test talks to.
type shell struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

// runShell runs script in the shell at path until the test ends.
func runShell(t *testing.T, path, script string) *shell {
	t.Helper()
	cmd := exec.Command(path)
	cmd.Args = []string{"sh", "-c", script} // the name busybox picks its applet by
	return startShell(t, cmd)
}

// startShell starts cmd, which is or becomes a shell, until the test ends.
func startShell(t *testing.T, cmd *exec.Cmd) *shell {
	t.Helper()
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s := &shell{cmd: cmd, in: in, out: bufio.NewReader(out)}
	t.Cleanup(s.stop)
	return s
}

func (s *shell) pid() int { return s.cmd.Process.Pid }

func (s *shell) stop() {
	_ = s.in.Close()
	_ = s.cmd.Wait()
}

// next sends a line and waits for the line the script answers with.
func (s *shell) next(t *testing.T) {
	t.Helper()
	if _, err := io.WriteString(s.in, "\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.out.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
}

// testHostNS is the mount namespace the fixture gives PID 1.
const testHostNS = 4026531841

// A PID no process has here, for events of processes that are gone.
const gonePID = 1<<22 + 7

func TestProgramPath(t *testing.T) {
	asTrustedOwner(t)
	dir := t.TempDir()
	run := func(t *testing.T, f *programFixture, path string) ProgramAnswer {
		s := runShell(t, path, "read x")
		return f.answer(TraceEvent{PID: f.process(100, s.pid()), EventType: TraceOpen}, imageOf(t, path))
	}
	t.Run("a program", func(t *testing.T) {
		path := copyShell(t, dir, "a/tool")
		if got := run(t, newProgramFixture(t, "/"), path); got != (ProgramAnswer{path, true}) {
			t.Errorf("answer %+v, want %s on the host", got, path)
		}
	})
	t.Run("a copy under a known name in another folder", func(t *testing.T) {
		path := copyShell(t, dir, "b/sshd")
		if got := run(t, newProgramFixture(t, "/"), path); got != (ProgramAnswer{path, true}) {
			t.Errorf("answer %+v, want %s on the host", got, path)
		}
	})
	t.Run("a deleted file", func(t *testing.T) {
		path := copyShell(t, dir, "c/tool")
		f := newProgramFixture(t, "/")
		s := runShell(t, path, "read x")
		image := imageOf(t, path)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		got := f.answer(TraceEvent{PID: f.process(100, s.pid())}, image)
		if got != (ProgramAnswer{path + " (deleted)", false}) {
			t.Errorf("answer %+v, want %s (deleted), not on the host", got, path)
		}
	})
	// The host's root is another one for these, as it is for a process in a
	// container: what it names is not on the host.
	t.Run("another file at the path on the host", func(t *testing.T) {
		path := copyShell(t, dir, "d/tool")
		host := t.TempDir()
		copyShell(t, host, path)
		if got := run(t, newProgramFixture(t, host), path); got != (ProgramAnswer{Path: path}) {
			t.Errorf("answer %+v, want %s, not on the host", got, path)
		}
	})
	t.Run("no file at the path on the host", func(t *testing.T) {
		path := copyShell(t, dir, "e/tool")
		if got := run(t, newProgramFixture(t, t.TempDir()), path); got != (ProgramAnswer{Path: path}) {
			t.Errorf("answer %+v, want %s, not on the host", got, path)
		}
	})
	t.Run("a path too long to carry", func(t *testing.T) {
		long := strings.Repeat("d", 200)
		path := copyShell(t, dir, filepath.Join(long, long, long, "tool"))
		got := run(t, newProgramFixture(t, "/"), path)
		if got.OnHost || !strings.HasPrefix(got.Path, "[cut]") || len(got.Path) > maxProgramPath ||
			!strings.HasSuffix(got.Path, "/tool") || !strings.Contains(got.Path, "ddd...ddd") {
			t.Errorf("answer %+v of %d bytes, want the two ends behind a mark", got, len(got.Path))
		}
	})
}

// An inode number alone does not name a file: the device and, where the file
// system tells it, the generation have to be the recorded ones.
func TestProgramIdentity(t *testing.T) {
	asTrustedOwner(t)
	path := copyShell(t, t.TempDir(), "tool")
	image := imageOf(t, path)
	evt := TraceEvent{PID: 100}
	s := runShell(t, path, "read x")
	otherDevice, otherGeneration := image, image
	otherDevice.Dev++
	otherGeneration.Gen++
	for name, other := range map[string]protectedImageKey{"device": otherDevice, "generation": otherGeneration} {
		t.Run(name, func(t *testing.T) {
			if name == "generation" && image.Gen == 0 {
				t.Skip("the file system tells no generation")
			}
			f := newProgramFixture(t, "/")
			f.process(evt.PID, s.pid())
			if got := f.answer(evt, other); got != (ProgramAnswer{}) {
				t.Errorf("another %s: %+v, want no path", name, got)
			}
		})
	}
}

func TestProgramAfterExec(t *testing.T) {
	asTrustedOwner(t)
	dir := t.TempDir()
	first, second := copyShell(t, dir, "first/sh"), copyShell(t, dir, "second/sh")
	a, b := imageOf(t, first), imageOf(t, second)
	s := runShell(t, first, "read x; exec "+second+" -c 'echo up; read y'")
	f := newProgramFixture(t, "/")
	evt := TraceEvent{PID: f.process(100, s.pid()), ProcessStartNs: 1, EventType: TraceOpen}
	if got := f.answer(evt, a); got != (ProgramAnswer{first, true}) {
		t.Fatalf("before the exec: %+v", got)
	}
	s.next(t)
	if got := f.answer(evt, b); got != (ProgramAnswer{second, true}) {
		t.Errorf("after the exec: %+v, want %s", got, second)
	}

	// An event from before the exec, read after it: /proc names the new program,
	// which is not the file the event records.
	late := newProgramFixture(t, "/")
	evt.PID = late.process(100, s.pid())
	if got := late.answer(evt, a); got != (ProgramAnswer{}) {
		t.Errorf("read after the exec: %+v, want no path", got)
	}
	// With the file of the exec that started it, the event is named all the same.
	late = newProgramFixture(t, "/")
	evt.PID = late.process(100, s.pid())
	late.cache.of(late.proc, &TraceEvent{PID: 100, ProcessStartNs: 1, EventType: TraceExecve, Filename: first}, imageOf(t, "/bin/true"), testHostNS)
	if got := late.answer(evt, a); got != (ProgramAnswer{first, true}) {
		t.Errorf("read after the exec, its file known: %+v, want %s", got, first)
	}
}

func TestProgramPIDReused(t *testing.T) {
	asTrustedOwner(t)
	dir := t.TempDir()
	first := copyShell(t, dir, "first/sh")
	// The same file under another name: the image of both processes is one.
	second := filepath.Join(dir, "second", "sh")
	if err := os.MkdirAll(filepath.Dir(second), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(first, second); err != nil {
		t.Fatal(err)
	}
	image := imageOf(t, first)
	f := newProgramFixture(t, "/")
	old := runShell(t, first, "read x")
	evt := TraceEvent{PID: f.process(100, old.pid()), ProcessStartNs: 1}
	if got := f.answer(evt, image); got != (ProgramAnswer{first, true}) {
		t.Fatalf("first process: %+v", got)
	}
	old.stop()
	f.process(100, runShell(t, second, "read x").pid())
	evt.ProcessStartNs = 2
	if got := f.answer(evt, image); got != (ProgramAnswer{second, true}) {
		t.Errorf("the next process with the PID: %+v, want %s", got, second)
	}
}

// Hard links are one file to the kernel, as all of coreutils on some systems. A process is named
// by the one it was started as, and by none when that cannot be told.
func TestProgramWithSeveralNames(t *testing.T) {
	asTrustedOwner(t)
	dir := t.TempDir()
	first, second := copyShell(t, dir, "first"), filepath.Join(dir, "second")
	if err := os.Link(first, second); err != nil {
		t.Fatal(err)
	}
	image, other := imageOf(t, first), imageOf(t, "/bin/true")
	script := filepath.Join(dir, "script")
	writeFile(t, script, "#!"+first+"\n", 0o755)
	above := filepath.Join(dir, "above") // a script whose interpreter is one
	writeFile(t, above, "#!"+script+"\n", 0o755)
	event := func(kind uint32, file string, ret int64) TraceEvent {
		return TraceEvent{ProcessStartNs: 1, EventType: kind, Filename: file, RetVal: ret}
	}
	start := func(file string) TraceEvent { return event(TraceExecve, file, 0) }
	started := event(TraceExecExit, "", 0)
	by := func(tid uint32, evt TraceEvent) TraceEvent {
		evt.TID = tid
		return evt
	}
	failed := event(TraceExecExit, "", -2)
	for _, c := range []struct {
		name string
		runs string // what the process runs when it is read, "" when it is gone
		// The events of the process, which runs another file until a start succeeds.
		events    []TraceEvent
		want      string
		container bool
	}{
		{"gone, the other name found before", "", []TraceEvent{start(second), started}, second, false},
		{"it runs the other name by now", second, []TraceEvent{start(first), started}, first, false},
		{"it started the other name", "", []TraceEvent{start(first), started, start(second), started}, second, false},
		{"it failed to start the other name", "", []TraceEvent{start(first), started, start(second), event(TraceExecExit, "", -7)}, first, false},
		{"it started the other name unseen", second, []TraceEvent{start(first), started, started}, second, false},
		{"gone, its start not seen", "", []TraceEvent{event(TraceOpen, "", 0)}, "", false},
		{"gone, a script of a script", "", []TraceEvent{start(above), started}, first, false},
		{"two threads tried, one can have started either", "", []TraceEvent{by(7, start(first)), by(8, start(second)), started}, "", false},
		{"two threads tried, it runs the first", first, []TraceEvent{by(7, start(first)), by(8, start(second)), started}, first, false},
		{"the other thread failed", "", []TraceEvent{by(7, start(first)), by(8, start(second)), by(8, failed), started}, first, false},
		{"the first thread failed", "", []TraceEvent{by(7, start(first)), by(8, start(second)), by(7, failed), started}, second, false},
		{"one thread tried twice", "", []TraceEvent{by(7, start(first)), by(7, start(second)), started}, second, false},
		{"the first thread of the process ends for the start of another one", "",
			[]TraceEvent{by(7, start(second)), event(TraceExit, "", 0), started}, second, false},
		{"another start after that of two threads", "",
			[]TraceEvent{by(7, start(first)), by(8, start(second)), started, start(second), started}, second, false},
		{"in a container, it runs the other name by now", second, []TraceEvent{start(first), started}, first, true},
		{"in a container, it runs a script", second, []TraceEvent{start(script), started}, first, true},
		{"in a container, gone", "", []TraceEvent{start(second), started}, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			host := "/"
			if c.container {
				host = t.TempDir() // has none of the files
			}
			f := newProgramFixture(t, host)
			parent := f.process(200, runShell(t, first, "read x").pid())
			if got := f.answer(TraceEvent{PID: parent}, image); got.Path != first {
				t.Fatalf("the other process: %+v", got)
			}
			pid := uint32(gonePID)
			if c.runs != "" {
				pid = f.process(100, runShell(t, c.runs, "read x").pid())
			}
			var got ProgramAnswer
			ran := other // until it starts a file, or when its start is not seen
			for _, evt := range c.events {
				evt.PID = pid
				if evt.EventType == TraceExit {
					evt.TID = pid
					f.answer(evt, protectedImageKey{})
					continue
				}
				if evt.EventType != TraceExecve && evt.RetVal == 0 {
					ran = image
				}
				got = f.answer(evt, ran)
			}
			if want := (ProgramAnswer{c.want, c.want != "" && !c.container}); got != want {
				t.Errorf("answer %+v, want %+v", got, want)
			}
		})
	}
}

func TestProgramOfAProcessThatIsGone(t *testing.T) {
	asTrustedOwner(t)
	dir := t.TempDir()
	path := copyShell(t, dir, "tool")
	image, other := imageOf(t, path), imageOf(t, "/bin/true")
	script := filepath.Join(dir, "script")
	writeFile(t, script, "#!/bin/sh\n", 0o755)
	wrapper := filepath.Join(dir, "wrapper") // as pg_dump is a script that Perl runs
	writeFile(t, wrapper, "#! "+path+" -w\nexit\n", 0o755)
	refused := writeFile(t, filepath.Join(dir, "refused"), "#!"+path+"\n", 0o644)
	// dir/way leads to dir/deep/er: ".." after it is dir/deep, where the tool has a link.
	if err := errors.Join(os.MkdirAll(filepath.Join(dir, "deep", "er"), 0o755),
		os.Symlink(filepath.Join(dir, "deep", "er"), filepath.Join(dir, "way")), os.Symlink(path, filepath.Join(dir, "deep", "tool"))); err != nil {
		t.Fatal(err)
	}
	exec := func(filename, cwd string) TraceEvent {
		return TraceEvent{PID: gonePID, EventType: TraceExecve, Filename: filename, Cwd: cwd}
	}
	for _, c := range []struct {
		name   string
		before []TraceEvent // events of the process while it ran another file
		want   ProgramAnswer
	}{
		{"nothing known", nil, ProgramAnswer{}},
		{"the file of its exec", []TraceEvent{exec(path, "")}, ProgramAnswer{path, true}},
		{"a relative exec file", []TraceEvent{exec("./tool", dir)}, ProgramAnswer{path, true}},
		{"an exec of another file, such as a script", []TraceEvent{exec(script, "")}, ProgramAnswer{}},
		{"an exec of a script that the file runs", []TraceEvent{exec(wrapper, "")}, ProgramAnswer{path, true}},
		{"an exec of a device", []TraceEvent{exec("/dev/zero", "")}, ProgramAnswer{}},
		{"an exec of a script that nobody may run", []TraceEvent{exec(refused, "")}, ProgramAnswer{}},
		{"a way through a link and back", []TraceEvent{exec(filepath.Join(dir, "way")+"/../tool", "")}, ProgramAnswer{path, true}},
		{"a relative way back", []TraceEvent{exec("../tool", filepath.Join(dir, "deep"))}, ProgramAnswer{path, true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newProgramFixture(t, "/")
			for _, evt := range c.before {
				f.cache.of(f.proc, &evt, other, testHostNS)
			}
			f.settle()
			if got := f.answer(TraceEvent{PID: gonePID}, image); got != c.want {
				t.Errorf("answer %+v, want %+v", got, c.want)
			}
		})
	}
	// A short-lived tool in a folder like /tmp keeps its path, without exe_on_host.
	t.Run("the file of its exec, in a folder others can write", func(t *testing.T) {
		shared := filepath.Join(dir, "shared")
		if err := errors.Join(os.Mkdir(shared, 0o755), os.Chmod(shared, 0o777|os.ModeSticky)); err != nil {
			t.Fatal(err)
		}
		tool := copyShell(t, shared, "tool")
		f := newProgramFixture(t, "/")
		evt := exec(tool, "")
		f.cache.of(f.proc, &evt, other, testHostNS)
		f.settle()
		if got := f.answer(TraceEvent{PID: gonePID}, imageOf(t, tool)); got != (ProgramAnswer{Path: tool}) {
			t.Errorf("answer %+v, want %s", got, tool)
		}
	})
	t.Run("a file found before", func(t *testing.T) {
		f := newProgramFixture(t, "/")
		s := runShell(t, path, "read x")
		f.answer(TraceEvent{PID: f.process(100, s.pid())}, image)
		if got := f.answer(TraceEvent{PID: gonePID}, image); got != (ProgramAnswer{path, true}) {
			t.Errorf("answer %+v, want %s", got, path)
		}
	})
}

// A process that runs what its parent does has the name of that one's program, also when it ends
// before it is read. A parent that did not make it names nothing.
func TestProgramOfAProcessMadeByAnother(t *testing.T) {
	asTrustedOwner(t)
	dir := t.TempDir()
	first := copyShell(t, dir, "first")
	if err := os.Link(first, filepath.Join(dir, "second")); err != nil {
		t.Fatal(err)
	}
	image, other := imageOf(t, first), imageOf(t, "/bin/true")
	var boot unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot); err != nil {
		t.Fatal(err)
	}
	now, err := monotonicNow()
	if err != nil {
		t.Fatal(err)
	}
	const second = uint64(time.Second)
	for _, c := range []struct {
		name  string
		made  uint64 // the start of the process, after the exec of its parent when above 5
		comm  string
		image protectedImageKey
		want  string
	}{
		{"made by it", 6, "first", image, first},
		{"made before its parent started the program", 4, "first", image, ""},
		{"adopted by it", 6, "second", image, ""},
		{"it runs another file", 6, "first", other, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newProgramFixture(t, "/")
			parent := TraceEvent{PID: gonePID, TID: gonePID, ProcessStartNs: 1, EventType: TraceExecve, Filename: first}
			f.answer(parent, other)
			parent.EventType, parent.Filename, parent.Comm, parent.MonotonicNs = TraceExecExit, "", "first", now-5*second
			if got := f.answer(parent, image); got.Path != first {
				t.Fatalf("the parent: %+v", got)
			}
			child := TraceEvent{PID: gonePID + 1, TID: gonePID + 1, PPID: gonePID, Comm: c.comm,
				ProcessStartNs: u64FromInt64(boot.Nano()) - 10*second + c.made*second, EventType: TraceExecve, Filename: "/bin/none"}
			if got := f.answer(child, c.image); got.Path != c.want {
				t.Errorf("%+v, want %q", got, c.want)
			}
		})
	}
}

// A process of a container that is gone has the name its exec asked for in the root of its parent,
// when that is in the same mount namespace.
func TestProgramOfAGoneProcessInItsParentsRoot(t *testing.T) {
	asTrustedOwner(t)
	dir := t.TempDir()
	first, second := copyShell(t, dir, "first"), filepath.Join(dir, "second")
	if err := os.Link(first, second); err != nil {
		t.Fatal(err)
	}
	image, other := imageOf(t, first), imageOf(t, "/bin/true")
	here := mountNS("/proc", uint32(os.Getpid()))
	for _, c := range []struct {
		name  string
		mntNS uint32
		want  string
	}{{"in the namespace of its parent", here, second}, {"in another one", here + 1, ""}, {"in one the kernel did not record", 0, ""}} {
		t.Run(c.name, func(t *testing.T) {
			f := newProgramFixture(t, t.TempDir()) // the host has none of the files
			evt := TraceEvent{PID: gonePID, TID: gonePID, PPID: f.process(200, os.Getpid()), EventType: TraceExecve, Filename: second}
			f.cache.of(f.proc, &evt, other, c.mntNS)
			evt.EventType, evt.Filename = TraceExecExit, ""
			p := f.cache.of(f.proc, &evt, image, c.mntNS)
			f.settle()
			if got, pending := p.Answer(); pending || got != (ProgramAnswer{Path: c.want}) {
				t.Errorf("answer %+v (pending %v), want %q", got, pending, c.want)
			}
		})
	}
}

// The path of a file in a chroot is that of the file, not the one its processes use.
func TestProgramInAChroot(t *testing.T) {
	asTrustedOwner(t)
	jail := t.TempDir()
	date := copyShell(t, jail, "usr/bin/date")
	if err := errors.Join(os.Link(date, filepath.Join(jail, "tool")), os.Symlink("/usr/bin/date", filepath.Join(jail, "now"))); err != nil {
		t.Fatal(err)
	}
	f := newProgramFixture(t, "/")
	f.link(jail, "200/root")
	f.link("/proc/self/mountinfo", "200/mountinfo")
	f.link("mnt:["+strconv.Itoa(testHostNS)+"]", "200/ns/mnt")
	evt := TraceEvent{PID: gonePID, PPID: 200, EventType: TraceExecve, Filename: "/now"}
	f.answer(evt, imageOf(t, "/bin/true"))
	evt.EventType, evt.Filename = TraceExecExit, ""
	if got := f.answer(evt, imageOf(t, date)); got != (ProgramAnswer{Path: date}) {
		t.Errorf("answer %+v, want %s", got, date)
	}
}

// A batch waits for the first check of a program, and not for one that does not come.
func TestProgramAwait(t *testing.T) {
	p, answer := &Program{}, ProgramAnswer{Path: "/usr/bin/tool"}
	time.AfterFunc(5*time.Millisecond, func() { p.answer.Store(&answer) })
	ReturnedProgram(p, "/srv/tool").Await(time.Now().Add(10 * time.Second))
	if got, _ := p.Answer(); got != answer {
		t.Errorf("after the wait: %+v", got)
	}
	begin := time.Now()
	(&Program{}).Await(begin.Add(20 * time.Millisecond))
	(&Program{}).Await(time.Time{})
	(*Program)(nil).Await(begin.Add(10 * time.Second))
	if took := time.Since(begin); took < 20*time.Millisecond || took > 5*time.Second {
		t.Errorf("waited %s", took)
	}
}

const noOpenat2Env = "WAFIO_TEST_NO_OPENAT2"

// The agent's service refuses openat2 (RestrictSUIDSGID in the unit file). Programs have the
// same names there.
func TestProgramWithoutOpenat2(t *testing.T) {
	if os.Getenv(noOpenat2Env) == "" {
		cmd := exec.Command(testBinary(t), "-test.run=^TestProgram", "-test.v")
		cmd.Env = append(os.Environ(), noOpenat2Env+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestProgramOnHostNeedsRootAlone") {
			t.Errorf("%v\n%s", err, out)
		}
		return
	}
	if _, err := unix.Openat2(unix.AT_FDCWD, "/", &unix.OpenHow{Flags: unix.O_PATH}); err != unix.ENOSYS {
		t.Errorf("openat2 is not refused: %v", err)
	}
}

// refuseOpenat2 has the kernel refuse openat2 to this process and what it starts, as systemd does.
func refuseOpenat2() error {
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0}, // the number of the call
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: unix.SYS_OPENAT2},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return errno
	}
	return nil
}

func init() {
	if os.Getenv(noOpenat2Env) != "" {
		if err := refuseOpenat2(); err != nil {
			panic(err)
		}
	}
}

// A write lease holds an open of its file until the lease breaks. The lookup of a
// script's interpreter does not wait for it.
func TestInterpreterOfALeasedScript(t *testing.T) {
	script := filepath.Join(t.TempDir(), "leased")
	writeFile(t, script, "#!/bin/sh\n", 0o755)
	f := newProgramFixture(t, "/")
	holder, err := os.Open(script)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	if _, err := unix.FcntlInt(holder.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		t.Skipf("no lease on this file: %v", err)
	}
	done := make(chan string, 1)
	go func() { done <- interpreterOf(f.proc, 1, script) }()
	select {
	case got := <-done:
		if got != "" {
			t.Errorf("interpreter of a leased script: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Error("the lookup waits for the lease")
		_ = holder.Close() // its open goes through
		<-done
	}
}

// In a mount namespace of its own the same file can have other libraries mounted
// over the real ones: it has its path, and the host is not said to hold it.
func TestProgramInAMountNamespaceOfItsOwn(t *testing.T) {
	asTrustedOwner(t)
	path := copyShell(t, t.TempDir(), "tool")
	image := imageOf(t, path)
	s := runShell(t, path, "read x")
	f := newProgramFixture(t, "/")
	pid := f.process(100, s.pid())
	answer := func(f *programFixture, ns uint32) ProgramAnswer {
		p := f.cache.of(f.proc, &TraceEvent{PID: pid, TID: pid}, image, ns)
		f.settle()
		got, _ := p.Answer()
		return got
	}
	// One process, which unshares and comes back without running another file.
	for _, c := range []struct {
		name   string
		ns     uint32
		onHost bool
	}{
		{"the host's", testHostNS, true},
		{"its own", testHostNS + 1, false},
		{"not recorded", 0, false},
		{"the host's again", testHostNS, true},
	} {
		if got := answer(f, c.ns); got != (ProgramAnswer{path, c.onHost}) {
			t.Errorf("in %s: %+v, want %s, on the host %v", c.name, got, path, c.onHost)
		}
	}
	blind := newProgramFixture(t, "/")
	pid = blind.process(100, s.pid())
	if err := os.Remove(filepath.Join(blind.proc, "1", "ns", "mnt")); err != nil {
		t.Fatal(err)
	}
	if got := answer(blind, testHostNS); got != (ProgramAnswer{Path: path}) {
		t.Errorf("with the host's namespace not readable: %+v", got)
	}
}

// exe_on_host is for a program that only root can change where it lies. A test run
// without root stands in for it (asTrustedOwner); TestKernelProgramPath has /tmp
// and a directory of another user.
func TestProgramOnHostNeedsRootAlone(t *testing.T) {
	asTrustedOwner(t)
	base := t.TempDir()
	dir := func(name string, mode os.FileMode) string {
		path := filepath.Join(base, name)
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, c := range []struct {
		name, folder string
		file         os.FileMode
		theirs       bool // everything belongs to an account that is not the trusted one
		onHost       bool
	}{
		{"a folder root alone writes", dir("own", 0o755), 0o755, false, true},
		{"a folder of another user", dir("other", 0o755), 0o755, true, false},
		{"a folder a group can write", dir("group", 0o775), 0o755, false, false},
		{"a folder under one a group can write", dir("group/below", 0o755), 0o755, false, false},
		{"a folder anyone can write, as /tmp", dir("shared", 0o777|os.ModeSticky), 0o755, false, false},
		{"a file a group can write", dir("file", 0o755), 0o775, false, false},
		{"started through a link anyone can change", "", 0o755, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			started := ""
			if c.folder == "" { // as the python of a virtual environment
				c.folder = dir("tools", 0o755)
				started = filepath.Join(dir("venv", 0o777|os.ModeSticky), "tool")
				if err := os.Symlink(filepath.Join(c.folder, "tool"), started); err != nil {
					t.Fatal(err)
				}
			}
			path := copyShell(t, c.folder, "tool")
			if err := os.Chmod(path, c.file); err != nil {
				t.Fatal(err)
			}
			if c.theirs {
				prev := trustedUID
				t.Cleanup(func() { trustedUID = prev })
				trustedUID++
			}
			f := newProgramFixture(t, "/")
			s := runShell(t, path, "read x")
			pid := f.process(100, s.pid())
			if started != "" {
				f.answer(TraceEvent{PID: pid, EventType: TraceExecve, Filename: started}, imageOf(t, "/bin/true"))
			}
			got := f.answer(TraceEvent{PID: pid, EventType: TraceExecExit}, imageOf(t, path))
			if got != (ProgramAnswer{path, c.onHost}) {
				t.Errorf("answer %+v, want %s, on the host %v", got, path, c.onHost)
			}
		})
	}
}

// An answer is checked again: what has left the path, or can be changed by others
// there now, is no longer said to be on the host, and a check that finds nothing
// keeps the name it had.
func TestProgramCheckedAgain(t *testing.T) {
	asTrustedOwner(t)
	dir := t.TempDir()
	path := copyShell(t, dir, "tool")
	image := imageOf(t, path)
	f := newProgramFixture(t, "/")
	s := runShell(t, path, "read x")
	evt := TraceEvent{PID: f.process(100, s.pid())}
	if got := f.answer(evt, image); got != (ProgramAnswer{path, true}) {
		t.Fatalf("first: %+v", got)
	}
	// The directory is opened to its group, and the file stays the same.
	for mode, onHost := range map[os.FileMode]bool{0o775: false, 0o755: true} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		f.forget()
		if got := f.answer(evt, image); got != (ProgramAnswer{path, onHost}) {
			t.Errorf("directory of mode %o: %+v", mode, got)
		}
	}
	// While an old answer waits for its check, the host is not said to hold the file.
	f.forget()
	f.cache.checks = programMaxChecks
	if got, pending := f.cache.of(f.proc, &evt, image, testHostNS).Answer(); !pending || got != (ProgramAnswer{Path: path}) {
		t.Errorf("waiting for a check: %+v, pending %v", got, pending)
	}
	f.cache.checks = 0
	// Checks that hang on one file system leave room for the programs of others.
	f.cache.onDevice = map[uint32]int{image.Dev: programMaxDeviceChecks}
	p := f.cache.of(f.proc, &evt, image, testHostNS)
	f.settle()
	if _, pending := p.Answer(); !pending {
		t.Error("one more check on a device that has its share")
	}
	f.cache.onDevice = map[uint32]int{image.Dev + 1: programMaxDeviceChecks}
	if got := f.answer(evt, image); got.Path != path {
		t.Errorf("with another device busy: %+v", got)
	}
	copyShell(t, dir, "new")
	if err := os.Rename(filepath.Join(dir, "new"), path); err != nil {
		t.Fatal(err)
	}
	f.forget()
	if got := f.answer(evt, image); got != (ProgramAnswer{path + " (deleted)", false}) {
		t.Errorf("after the file was replaced: %+v", got)
	}
	s.stop()
	f.forget()
	if got := f.answer(evt, image); got != (ProgramAnswer{Path: path + " (deleted)"}) {
		t.Errorf("after the process ended: %+v", got)
	}
}

// A ring reader reads one link for a program a process runs, not one for an event.
func TestProgramReadsPerEvent(t *testing.T) {
	path := copyShell(t, t.TempDir(), "tool")
	image := imageOf(t, path)
	f := newProgramFixture(t, "/")
	evt := TraceEvent{PID: f.process(100, runShell(t, path, "read x").pid()), ProcessStartNs: 1}
	f.answer(evt, image)
	if f.reads != 1 {
		t.Fatalf("%d links read for the first event, want 1", f.reads)
	}
	for range 1000 {
		f.cache.of(f.proc, &evt, image, testHostNS)
	}
	if f.reads != 1 {
		t.Errorf("%d links read after 1000 more events, want 1", f.reads)
	}
	// The exit has no memory map left, and ends what is kept of the process.
	exit := TraceEvent{PID: evt.PID, TID: evt.PID, ProcessStartNs: 1, EventType: TraceExit}
	if answer, _ := f.cache.of(f.proc, &exit, protectedImageKey{}, 0).Answer(); answer.Path != path {
		t.Errorf("exit event: %+v, want %s", answer, path)
	}
	if n := len(f.cache.processes); n != 0 || f.reads != 1 {
		t.Errorf("after the exit: %d processes kept, %d links read", n, f.reads)
	}
}

func TestProgramCacheIsBounded(t *testing.T) {
	f := newProgramFixture(t, t.TempDir())
	for i := range programMaxProcesses + 500 {
		f.cache.of(f.proc, &TraceEvent{PID: uint32(gonePID + i)}, protectedImageKey{Ino: uint64(i + 1)}, testHostNS)
	}
	f.settle()
	if p, n := len(f.cache.processes), len(f.cache.names); p != programMaxProcesses || n != programMaxNames {
		t.Errorf("%d processes and %d names kept, want %d and %d", p, n, programMaxProcesses, programMaxNames)
	}
}

// The program is behind the identity of a record, and the path of an opened file
// behind the program. Records of older objects have no program.
func TestProgramInARingRecord(t *testing.T) {
	image := protectedImageKey{Ino: 0x1122334455, Dev: 8<<20 | 1, Gen: 77}
	record := func(size int) []byte {
		b := make([]byte, size)
		if size == TraceEventSizeWithImage || size == TraceEventSizeWithImage+256 {
			binary.LittleEndian.PutUint64(b[1440:], image.Ino)
			binary.LittleEndian.PutUint32(b[1448:], image.Dev)
			binary.LittleEndian.PutUint32(b[1452:], image.Gen)
			binary.LittleEndian.PutUint64(b[1456:], testHostNS)
		}
		return b
	}
	for _, c := range []struct {
		size, fileAt int
		image        protectedImageKey
	}{
		{1432, 0, protectedImageKey{}},
		{1440, 0, protectedImageKey{}},
		{1464, 0, image},
		{1440 + 256, 1440, protectedImageKey{}},
		{1464 + 256, 1464, image},
	} {
		b := record(c.size)
		file := ""
		if c.fileAt != 0 {
			file = "/data/opened"
			copy(b[c.fileAt:], file)
		}
		if got := recordImage(b); got != c.image {
			t.Errorf("%d bytes: program %+v, want %+v", c.size, got, c.image)
		}
		wantNS := uint32(0)
		if c.image != (protectedImageKey{}) {
			wantNS = testHostNS
		}
		if got := recordMountNS(b); got != wantNS {
			t.Errorf("%d bytes: mount namespace %d, want %d", c.size, got, wantNS)
		}
		copy(b[96:], "/srv/link/../tool") // where that leads depends on the link
		if got := recordFilename(b); got != "/srv/link/../tool" {
			t.Errorf("%d bytes: file name %q", c.size, got)
		}
		if got := openedFile(b); got != file {
			t.Errorf("%d bytes: opened file %q, want %q", c.size, got, file)
		}
	}
}

// The programs of real processes as the trace names them: the identity the kernel
// records is the one the checks find, on each kind of file system.
func TestKernelProgramPath(t *testing.T) {
	tm, disk := programLab(t)
	// made is a new directory with this mode and owner, whatever the umask.
	made := func(name string, mode os.FileMode, uid int) string {
		t.Helper()
		dir := filepath.Join(disk, name)
		if err := errors.Join(os.Mkdir(dir, 0o755), os.Chmod(dir, mode), os.Chown(dir, uid, 0)); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	mount := func(kind, options string) string {
		dir := made(kind, 0o755, 0)
		if err := unix.Mount("none", dir, kind, 0, options); err != nil {
			t.Fatalf("mount %s: %v", kind, err)
		}
		t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
		return dir
	}
	memory := mount("tmpfs", "mode=0755")
	lower, upper, work := filepath.Join(disk, "lower"), filepath.Join(disk, "upper"), filepath.Join(disk, "work")
	copyShell(t, lower, "tool/sshd")
	for _, dir := range []string{upper, work} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	overlay := mount("overlay", "lowerdir="+lower+",upperdir="+upper+",workdir="+work)

	markers := t.TempDir()
	marker := func(name string) string { return writeFile(t, filepath.Join(markers, name), "", 0o644) }
	var sent []QueuedTraceEvent
	// expect waits for the open of marker by pid and checks what it would be sent with.
	expect := func(what string, pid int, marker string, want ProgramAnswer) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			sent = append(sent, tm.DrainTraceBatch(0)...)
			i := slices.IndexFunc(sent, func(q QueuedTraceEvent) bool {
				return int(q.Event.PID) == pid && q.Event.Filename == marker
			})
			if i < 0 {
				continue
			}
			for ; ; time.Sleep(time.Millisecond) {
				tm.programs.mu.Lock()
				running := tm.programs.checks
				tm.programs.mu.Unlock()
				if running == 0 {
					break
				}
			}
			if got, pending := sent[i].Program.Answer(); pending || got != want {
				t.Errorf("%s: %+v (pending %v), want %+v", what, got, pending, want)
			}
			return
		}
		t.Errorf("%s: no open of %s by %d", what, marker, pid)
	}
	// open is the script line that opens a marker and waits for the next one.
	open := func(marker string) string { return ": < " + marker + "; echo up; read x" }
	up := func(s *shell) {
		t.Helper()
		if line, err := s.out.ReadString('\n'); err != nil || line != "up\n" {
			t.Fatalf("%q, %v", line, err)
		}
	}

	for _, fs := range []struct{ kind, path string }{
		{"ext4", copyShell(t, disk, "tool/sshd")},
		{"tmpfs", copyShell(t, memory, "tool/sshd")},
		{"overlayfs", filepath.Join(overlay, "tool/sshd")},
	} {
		m := marker(fs.kind)
		s := runShell(t, fs.path, open(m))
		up(s)
		expect(fs.kind, s.pid(), m, ProgramAnswer{fs.path, true})
	}

	// Where an account other than root can change the program or a directory.
	if st, err := os.Stat("/tmp"); err != nil || st.Mode().Perm()&0o002 == 0 {
		t.Fatalf("/tmp is not writable by everyone here: %v", err)
	}
	tmp, err := os.MkdirTemp("/tmp", "program")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	for _, c := range []struct{ what, dir string }{
		{"in /tmp", tmp},
		{"in a directory of another user", made("theirs", 0o755, 1000)},
		{"in a directory a group can write", made("group", 0o775, 0)},
	} {
		path, m := copyShell(t, c.dir, "tool"), marker(filepath.Base(c.dir))
		s := runShell(t, path, open(m))
		up(s)
		expect(c.what, s.pid(), m, ProgramAnswer{Path: path})
	}

	first, second := copyShell(t, disk, "first/sh"), copyShell(t, disk, "second/sh")
	before, after := marker("before"), marker("after")
	s := runShell(t, first, ": < "+before+"; exec "+second+" -c '"+open(after)+"'")
	up(s)
	expect("before an exec", s.pid(), before, ProgramAnswer{first, true})
	expect("after an exec", s.pid(), after, ProgramAnswer{second, true})

	short, m := copyShell(t, disk, "short/sh"), marker("short")
	s = runShell(t, short, ": < "+m)
	s.stop()
	expect("a process that is gone", s.pid(), m, ProgramAnswer{short, true})

	gone, kept, deleted := copyShell(t, disk, "gone/sh"), marker("kept"), marker("deleted")
	s = runShell(t, gone, open(kept)+"; "+open(deleted))
	up(s)
	expect("before the delete", s.pid(), kept, ProgramAnswer{gone, true})
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	time.Sleep(programRecheck)
	s.next(t)
	expect("a deleted file", s.pid(), deleted, ProgramAnswer{gone + " (deleted)", false})

	// The very file of the host, run the way `unshare -m` runs it, by a process
	// that stays and by one that is gone at once.
	alone := copyShell(t, disk, "alone/sh")
	unshared := func(script string) *shell {
		cmd := exec.Command(alone)
		cmd.Args = []string{"sh", "-c", script}
		cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
		return startShell(t, cmd)
	}
	m = marker("alone")
	s = unshared(open(m))
	up(s)
	expect("in a mount namespace of its own", s.pid(), m, ProgramAnswer{Path: alone})
	m = marker("alone-gone")
	s = unshared(": < " + m)
	s.stop()
	expect("gone from a mount namespace of its own", s.pid(), m, ProgramAnswer{Path: alone})

	// A mount namespace of its own, as a container has: the path names another file
	// on the host.
	inside, m := made("inside", 0o755, 0), marker("inside")
	copyShell(t, inside, "sh")
	cmd := exec.Command(testBinary(t), "-test.run=^TestProgramMountHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), programHelperEnv+"="+strings.Join([]string{inside, open(m)}, "\n"))
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	s = startShell(t, cmd)
	up(s)
	expect("a mount namespace of its own", s.pid(), m, ProgramAnswer{Path: filepath.Join(inside, "sh")})

	// Any account can take a folder of its own for its root, in a user namespace. The files in it
	// have the names of the host's there, and no name of the host's here.
	jail := made("jail", 0o755, 1000)
	date := copyShell(t, jail, "usr/bin/date")
	m = filepath.Join(jail, "jailed")
	writeFile(t, m, "", 0o644)
	if err := errors.Join(os.Chmod(disk, 0o755), os.Link(date, filepath.Join(jail, "tool")), os.Symlink("usr/bin/date", filepath.Join(jail, "now"))); err != nil {
		t.Fatal(err)
	}
	jailed := func(script string) *shell {
		cmd := exec.Command(testBinary(t), "-test.run=^TestProgramChrootHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), programHelperEnv+"="+strings.Join([]string{jail, script}, "\n"))
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER, Credential: &syscall.Credential{NoSetGroups: true},
			UidMappings: []syscall.SysProcIDMap{{HostID: 1000, Size: 1}}, GidMappings: []syscall.SysProcIDMap{{HostID: 1000, Size: 1}}}
		return startShell(t, cmd)
	}
	s = jailed(open("/jailed"))
	up(s)
	expect("in a chroot", s.pid(), "/jailed", ProgramAnswer{Path: date})
}

// programLab is a trace over a new directory on a disk, for a test in the lab VM.
func programLab(t *testing.T) (*TraceManager, string) {
	t.Helper()
	objects, images := os.Getenv("WAFIO_TEST_BPF_DIR"), os.Getenv("WAFIO_TEST_IMAGE_DIR")
	if objects == "" || images == "" || os.Geteuid() != 0 {
		t.Skip("needs root, WAFIO_TEST_BPF_DIR and WAFIO_TEST_IMAGE_DIR")
	}
	if err := rlimit.RemoveMemlock(); err != nil { // kernels before 5.11 charge maps to it
		t.Fatal(err)
	}
	// The root directory of the lab VM is the build user's: it counts as root's.
	prevDirs, prevMask := assumeTrustedDirs, unix.Umask(0o022)
	assumeTrustedDirs = map[string]bool{"/": true}
	t.Cleanup(func() {
		assumeTrustedDirs = prevDirs
		unix.Umask(prevMask)
	})
	disk, err := os.MkdirTemp(images, "program")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(disk) })
	tm := NewTraceManager(TraceManagerConfig{ObjectPath: filepath.Join(objects, "wafio_trace.o")}, log.New(io.Discard, "", 0))
	if err := tm.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tm.Stop() })
	return tm, disk
}

// A short script whose interpreter has hard links, which starts programs and then becomes one:
// all that happens while a process runs the interpreter is sent with the interpreter's name.
func TestKernelProgramOfAScript(t *testing.T) {
	if os.Getenv(noOpenat2Env) == "" { // as in the agent's service
		cmd := exec.Command(testBinary(t), "-test.run=^TestKernelProgramOfAScript$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), noOpenat2Env+"=1")
		out, err := cmd.CombinedOutput()
		switch {
		case err != nil:
			t.Errorf("%v\n%s", err, out)
		case strings.Contains(string(out), "--- SKIP"):
			t.Skip("needs the lab VM")
		}
		return
	}
	tm, disk := programLab(t)
	interpreter := copyShell(t, disk, "sh")
	if err := os.Link(interpreter, filepath.Join(disk, "shell")); err != nil {
		t.Fatal(err)
	}
	body := "\n/bin/cat /dev/null\n/bin/cat /dev/null\nexec /bin/cat /dev/null\n"
	plain := writeFile(t, filepath.Join(disk, "plain"), "#!"+interpreter+body, 0o755)
	found := writeFile(t, filepath.Join(disk, "found"), "#!/bin/env sh"+body, 0o755)

	const runs = 25
	for _, script := range []string{plain, found} {
		loop := exec.Command("/bin/sh", "-c", "set --"+strings.Repeat(" x", runs)+"; for i; do "+script+"; done")
		loop.Env = []string{"PATH=" + disk + ":/bin"}
		if out, err := loop.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		var sent []QueuedTraceEvent
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			sent = append(sent, tm.DrainTraceBatch(0)...)
		}
		started, unnamed := 0, 0
		interprets := make(map[uint32]bool) // the processes that run the interpreter
		for _, q := range sent {
			pid := q.Event.PID
			if _, seen := interprets[pid]; !seen {
				interprets[pid] = interprets[q.Event.PPID] // made by one, and has not started another program
			}
			if q.Event.EventType == TraceExecExit && q.Event.RetVal == 0 {
				asked := q.Program.AskedPath()
				interprets[pid] = asked == plain || asked == interpreter
				if interprets[pid] {
					started++
				}
			}
			got, pending := q.Program.Answer()
			if interprets[pid] && (pending || got != (ProgramAnswer{interpreter, true})) {
				if unnamed++; unnamed <= 5 {
					t.Errorf("%s: %s %q by %d of %d: %+v (pending %v), asked %q", filepath.Base(script), q.Event.EventName,
						q.Event.Filename, pid, q.Event.PPID, got, pending, q.Program.AskedPath())
				}
			}
		}
		if started != runs || unnamed != 0 {
			t.Errorf("%s: %d starts of the interpreter with the path asked for, want %d; %d events without its name",
				filepath.Base(script), started, runs, unnamed)
		}
	}
}

// Two threads of a process that start a hard link of one file each: the process then has the name
// of the one that ran.
func TestKernelProgramOfTwoThreads(t *testing.T) {
	tm, disk := programLab(t)
	first := copyShell(t, disk, "first")
	second := filepath.Join(disk, "second")
	if err := os.Link(first, second); err != nil {
		t.Fatal(err)
	}
	ran := map[string]string{writeFile(t, first+"-ran", "", 0o644): first, writeFile(t, second+"-ran", "", 0o644): second}
	const runs = 60
	for range runs {
		cmd := exec.Command(testBinary(t), "-test.run=^TestProgramThreadsHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), programHelperEnv+"="+first+"\n"+second)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	type process struct {
		tried   []string
		program *Program
		asked   string
	}
	processes, both, seen := make(map[uint32]*process), 0, 0
	for deadline := time.Now().Add(20 * time.Second); seen < runs && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		for _, q := range tm.DrainTraceBatch(0) {
			p := processes[q.Event.PID]
			if p == nil {
				p = &process{}
				processes[q.Event.PID] = p
			}
			switch {
			case q.Event.EventType == TraceExecve && (q.Event.Filename == first || q.Event.Filename == second):
				p.tried = append(p.tried, q.Event.Filename)
			case q.Event.EventType == TraceExecExit && q.Event.RetVal == 0 && len(p.tried) > 0:
				p.program, p.asked = q.Program, q.Program.AskedPath()
			case ran[q.Event.Filename] != "" && p.program != nil:
				seen++
				ran := ran[q.Event.Filename]
				if len(p.tried) > 1 {
					both++
				}
				var path string
				if !endsSoon(func() bool { answer, pending := p.program.Answer(); path = answer.Path; return !pending }) {
					t.Fatalf("%d: no answer", q.Event.PID)
				}
				if path != ran || p.asked != ran {
					t.Errorf("%d tried %v and ran %s: path %q, asked %q", q.Event.PID, p.tried, ran, path, p.asked)
				}
			}
		}
	}
	t.Logf("%d of %d seen, %d of them with two starts at the same time", seen, runs, both)
	if seen != runs || both == 0 {
		t.Error("not every process was seen, or none started two files at the same time")
	}
}

// TestProgramThreadsHelper is a process of the test above.
func TestProgramThreadsHelper(t *testing.T) {
	first, second, ok := strings.Cut(os.Getenv(programHelperEnv), "\n")
	if !ok {
		t.Skip("runs as the child of TestKernelProgramOfTwoThreads")
	}
	var ready atomic.Int32
	for _, name := range []string{first, second} {
		argv, err := syscall.SlicePtrFromStrings([]string{"sh", "-c", ": < " + name + "-ran"})
		if err != nil {
			t.Fatal(err)
		}
		path, err := syscall.BytePtrFromString(name)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			runtime.LockOSThread()
			for ready.Add(1); ready.Load() < 2; {
			}
			_, _, errno := syscall.RawSyscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&argv[0])), 0)
			panic(errno)
		}()
	}
	select {}
}

const programHelperEnv = "WAFIO_TEST_PROGRAM_HELPER"

// TestProgramMountHelper is the process of the test above with its own mount
// namespace: it mounts over a directory, puts a shell there and runs it.
// TestProgramChrootHelper is a process of the test above.
func TestProgramChrootHelper(t *testing.T) {
	dir, script, ok := strings.Cut(os.Getenv(programHelperEnv), "\n")
	if !ok {
		t.Skip("runs as the child of TestKernelProgramPath")
	}
	if err := errors.Join(syscall.Chroot(dir), os.Chdir("/")); err != nil {
		t.Fatal(err)
	}
	t.Fatal(syscall.Exec("/now", []string{"sh", "-c", script}, nil))
}

func TestProgramMountHelper(t *testing.T) {
	dir, script, ok := strings.Cut(os.Getenv(programHelperEnv), "\n")
	if !ok {
		t.Skip("runs as the child of TestKernelProgramPath")
	}
	if err := unix.Mount("none", dir, "tmpfs", 0, ""); err != nil {
		t.Fatal(err)
	}
	path := copyShell(t, dir, "sh")
	t.Fatal(syscall.Exec(path, []string{"sh", "-c", script}, os.Environ()))
}

// BenchmarkProgramOfAnEvent is what the program costs a ring reader for each event
// of a process it has seen.
func BenchmarkProgramOfAnEvent(b *testing.B) {
	var c programCache
	evt := TraceEvent{PID: uint32(os.Getpid()), ProcessStartNs: 1}
	image := protectedImageKey{Ino: 1}
	b.ReportAllocs()
	for b.Loop() {
		c.of("/proc", &evt, image, testHostNS)
	}
}

// The exec_exit of a process carries the path its exec named, which for a script is not the file
// that runs. Other events do not.
func TestProgramAskedPath(t *testing.T) {
	asTrustedOwner(t)
	dir := t.TempDir()
	path := copyShell(t, dir, "tool")
	image, other := imageOf(t, path), imageOf(t, "/bin/true")
	f := newProgramFixture(t, "/")
	of := func(event uint32, filename, cwd string, image protectedImageKey) *Program {
		evt := TraceEvent{PID: gonePID, TID: gonePID, EventType: event, Filename: filename, Cwd: cwd}
		p := f.cache.of(f.proc, &evt, image, testHostNS)
		f.settle()
		return p
	}
	if got := of(TraceExecve, "./script", "/srv", other).AskedPath(); got != "" {
		t.Errorf("the attempt: %q", got)
	}
	exit := of(TraceExecExit, "", "", image)
	if _, pending := exit.Answer(); exit.AskedPath() != "/srv/script" || pending {
		t.Errorf("the return: pending %v, asked %q", pending, exit.AskedPath())
	}
	if got := of(TraceOpen, "/etc/hosts", "", image).AskedPath(); got != "" {
		t.Errorf("a later event: %q", got)
	}
	// A return whose attempt was not seen names none, not the path of an earlier exec.
	if got := of(TraceExecExit, "", "", image).AskedPath(); got != "" {
		t.Errorf("a return without its attempt: %q", got)
	}
}

// A file a process of a mount namespace was shown to run keeps that name for one that can no
// longer be read there, as a server's child that ran its next program.
func TestProgramNameRememberedInItsNamespace(t *testing.T) {
	asTrustedOwner(t)
	path := copyShell(t, t.TempDir(), "tool")
	image := imageOf(t, path)
	s := runShell(t, path, "read x")
	f := newProgramFixture(t, t.TempDir()) // the host does not have the file
	answer := func(pid, ns uint32) ProgramAnswer {
		p := f.cache.of(f.proc, &TraceEvent{PID: pid, TID: pid}, image, ns)
		f.settle()
		got, _ := p.Answer()
		return got
	}
	const child = 101
	f.link("/usr/bin/true", "101/exe") // what it runs by now
	if got := answer(child, testHostNS+1); got != (ProgramAnswer{}) {
		t.Fatalf("before the name was seen: %+v", got)
	}
	if got := answer(f.process(100, s.pid()), testHostNS+1); got != (ProgramAnswer{Path: path}) {
		t.Fatalf("the parent: %+v, want %s", got, path)
	}
	f.forget()
	if got := answer(gonePID, testHostNS+1); got != (ProgramAnswer{Path: path}) {
		t.Errorf("a gone child: %+v, want %s", got, path)
	}
	if got := answer(gonePID+1, testHostNS+2); got != (ProgramAnswer{}) {
		t.Errorf("in another namespace: %+v", got)
	}
}
