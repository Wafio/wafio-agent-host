package ebpf

import (
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// The owner of a process can hold a write lease on its files under /proc. The reader of events
// does not wait for the lease to end.
func TestUnitReadDoesNotWaitForALease(t *testing.T) {
	f := newFakeCgroups(t, "")
	web := f.group("", "system.slice/web.service")
	f.process(70, "/system.slice/web.service", "/")
	held, err := os.Open(filepath.Join(f.proc, "70", "cgroup"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Close() })
	signal.Ignore(syscall.SIGIO) // the holder is told of the other open
	t.Cleanup(func() { signal.Reset(syscall.SIGIO) })
	if _, err := unix.FcntlInt(held.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
		t.Skip("no leases here:", err)
	}
	u := newUnitNames(f.fs, time.Hour)
	start := time.Now()
	name := unitAfterLearn(u, f, TraceEvent{CgroupID: web, PID: 70})
	if took := time.Since(start); name != "" || took > 5*time.Second {
		t.Errorf("unit %q after %s", name, took)
	}
}

// TestKernelServiceFacts is what trace events say of the service they come from on a real kernel:
// the unit of their cgroup, kept after the cgroup is gone, and of an exec the path asked for.
func TestKernelServiceFacts(t *testing.T) {
	objects := os.Getenv("WAFIO_TEST_BPF_DIR")
	if objects == "" || os.Geteuid() != 0 {
		t.Skip("needs root and WAFIO_TEST_BPF_DIR")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	const root = "/sys/fs/cgroup"
	// group makes a cgroup and returns its folder, open, and its number.
	group := func(path string) (*os.File, uint64) {
		t.Helper()
		dir := filepath.Join(root, path)
		var made []string
		for p := dir; p != root; p = filepath.Dir(p) {
			if _, err := os.Stat(p); err != nil {
				made = append(made, p)
			}
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			for _, p := range made {
				_ = os.Remove(p)
			}
		})
		f, err := os.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		var st syscall.Stat_t
		if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
			t.Fatal(err)
		}
		return f, st.Ino
	}

	// A cgroup number is not used again.
	_, first := group("system.slice/wafio-again.service")
	if err := os.Remove(filepath.Join(root, "system.slice/wafio-again.service")); err != nil {
		t.Fatal(err)
	}
	if _, second := group("system.slice/wafio-again.service"); second <= first {
		t.Errorf("cgroup number %d after %d", second, first)
	}

	before, _ := group("system.slice/wafio-before.service")
	served, _ := group("system.slice/wafio-served.service")
	tm := NewTraceManager(TraceManagerConfig{ObjectPath: filepath.Join(objects, "wafio_trace.o")}, log.New(io.Discard, "", 0))
	tm.units = newUnitNames(root, time.Hour) // as on a host that has been up for long
	if err := tm.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tm.Stop() })

	work := t.TempDir()
	script := writeFile(t, filepath.Join(work, "script"), "#!/bin/sh\n: < "+work+"/in-script\n", 0o755)
	writeFile(t, filepath.Join(work, "in-script"), "", 0o644)
	// The directory of a relative script is read from /proc: this one stays long enough.
	writeFile(t, filepath.Join(work, "waits"), "sleep 2\n", 0o644)
	command := func(in *os.File, line string) *exec.Cmd {
		cmd := exec.Command("/bin/sh", "-c", line) // busybox in the lab
		cmd.Dir = work
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(in.Fd())}
		return cmd
	}
	// run leaves the shell running: a service has a process that is there while events are read.
	run := func(in *os.File, line string) int {
		t.Helper()
		return startShell(t, command(in, line+"; read x")).pid()
	}
	var sent []QueuedTraceEvent
	// find waits for the event that is, and for the checks of programs to end.
	findIn := func(t *testing.T, what string, is func(e *TraceEvent) bool) *QueuedTraceEvent {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			sent = append(sent, tm.DrainTraceBatch(0)...)
			if i := slices.IndexFunc(sent, func(q QueuedTraceEvent) bool { return is(&q.Event) }); i >= 0 {
				for ; ; time.Sleep(time.Millisecond) {
					tm.programs.mu.Lock()
					running := tm.programs.checks
					tm.programs.mu.Unlock()
					if running == 0 {
						return &sent[i]
					}
				}
			}
		}
		t.Fatalf("no event: %s", what)
		return nil
	}
	find := func(what string, is func(e *TraceEvent) bool) *QueuedTraceEvent {
		t.Helper()
		return findIn(t, what, is)
	}

	deep, _ := group("system.slice/wafio-lab.service/own/session-5.scope")
	login, _ := group("user.slice/user-4242.slice/session-4242.scope")
	other, _ := group("system.slice/session-999.scope")
	for _, c := range []struct {
		in    *os.File
		unit  string
		fresh bool
	}{
		{deep, "wafio-lab.service", true},
		{login, "session-4242.scope", true},
		{other, "system.slice/session-999.scope", true},
		{before, "wafio-before.service", false},
	} {
		marker := writeFile(t, filepath.Join(work, "in-"+filepath.Base(c.unit)), "", 0o644)
		pid := run(c.in, ": < "+marker)
		q := find(marker, func(e *TraceEvent) bool { return int(e.PID) == pid && e.Filename == marker })
		if unit, fresh := tm.Unit(&q.Event); unit != c.unit || fresh != c.fresh {
			t.Errorf("unit %q, fresh %v, want %q, %v", unit, fresh, c.unit, c.fresh)
		}
	}

	code, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	// A service that was there before the agent is not fresh for a process PID 1 adopted, which
	// has parent 1 as any command PID 1 starts.
	mine := func(name string) string { return writeFile(t, filepath.Join(work, name), "", 0o644) }
	orphan := mine("in-orphan")
	// The shell and the one it starts end at once, so PID 1 adopts the last one.
	run(served, "(sh -c 'sleep 1; : < "+orphan+"; exec /bin/sleep 0' &)")
	q := find(orphan, func(e *TraceEvent) bool { return e.Filename == orphan })
	adopted := int(q.Event.PID)
	left := find("exec of the adopted", func(e *TraceEvent) bool {
		return e.EventType == TraceExecve && int(e.PID) == adopted && e.Filename == "/bin/sleep"
	})
	for _, e := range []*TraceEvent{&q.Event, &left.Event} {
		if unit, fresh := tm.Unit(e); e.PPID != 1 || e.ExeVerified || unit != "wafio-served.service" || fresh {
			t.Errorf("adopted: parent %d, verified %v, unit %q, fresh %v", e.PPID, e.ExeVerified, unit, fresh)
		}
	}

	// A command PID 1 starts in it, as a stop or a reload, is fresh with what it starts. The
	// service is not.
	t.Run("a command of PID 1", func(t *testing.T) {
		const pipe = "/tmp/pid1" // the lab's PID 1 reads it (scripts/kernel-lab/init)
		if fi, err := os.Stat(pipe); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
			t.Skip("needs the lab's PID 1")
		}
		marker := mine("in-served")
		copied := copyShell(t, work, "in/sh")
		line := "echo 0 >" + root + "/system.slice/wafio-served.service/cgroup.procs && exec " + copied + " -c '/bin/sleep 0; :'\n"
		if err := os.WriteFile(pipe, []byte(line), 0); err != nil {
			t.Fatal(err)
		}
		q := findIn(t, copied, func(e *TraceEvent) bool { return e.EventType == TraceExecve && e.Filename == copied })
		if unit, fresh := tm.Unit(&q.Event); q.Event.PPID != 1 || !q.Event.ExeVerified || unit != "wafio-served.service" || !fresh {
			t.Errorf("parent %d, verified %v, unit %q, fresh %v", q.Event.PPID, q.Event.ExeVerified, unit, fresh)
		}
		started := findIn(t, "what it starts", func(e *TraceEvent) bool {
			return e.EventType == TraceExecve && e.PPID == q.Event.PID && e.Filename == "/bin/sleep"
		})
		if unit, fresh := tm.Unit(&started.Event); unit != "wafio-served.service" || !fresh {
			t.Errorf("what it starts: unit %q, fresh %v", unit, fresh)
		}
		run(served, ": < "+marker)
		after := findIn(t, marker, func(e *TraceEvent) bool { return e.Filename == marker })
		if _, fresh := tm.Unit(&after.Event); fresh {
			t.Error("what else the service does is fresh")
		}
	})

	// A script run by its relative name: the attempt has the folder, the return the path asked
	// for, and the file that runs is the interpreter. An interpreter given a relative script
	// has the folder too.
	for _, c := range []struct{ line, file, asked string }{
		{"./script; :", "./script", script},
		{"/bin/sh ./waits; :", "/bin/sh", "/bin/sh"},
	} {
		sent = sent[:0]
		parent := run(deep, c.line)
		attempt := find(c.line, func(e *TraceEvent) bool {
			return e.EventType == TraceExecve && int(e.PPID) == parent && e.Filename == c.file
		})
		if attempt.Event.Cwd != work {
			t.Errorf("%s: folder %q, want %q", c.line, attempt.Event.Cwd, work)
		}
		exit := find(c.line, func(e *TraceEvent) bool { return e.EventType == TraceExecExit && e.PID == attempt.Event.PID })
		answer, _ := exit.Program.Answer()
		if got := exit.Program.AskedPath(); got != c.asked || filepath.Base(answer.Path) != "busybox" {
			t.Errorf("%s: asked %q, runs %q, want asked %q", c.line, got, answer.Path, c.asked)
		}
		// The cgroup is read when the event is: it is still named after the processes are gone.
		if unit, _ := tm.Unit(&exit.Event); unit != "wafio-lab.service" {
			t.Errorf("%s: unit %q", c.line, unit)
		}
	}

	// Many programs never seen, each gone at once: how often the return names the file.
	const programs = 40
	for i := range programs {
		writeFile(t, filepath.Join(work, "p"+strconv.Itoa(i)), string(code), 0o755)
	}
	sent = sent[:0]
	parent := run(deep, "i=0; while [ $i -lt "+strconv.Itoa(programs)+" ]; do ./p$i 0; i=$((i+1)); done; :")
	exits, named := 0, 0
	for deadline := time.Now().Add(10 * time.Second); exits < programs && time.Now().Before(deadline); {
		time.Sleep(250 * time.Millisecond) // the agent's tick
		for _, q := range tm.DrainTraceBatch(0) {
			if q.Event.EventType == TraceExecExit && int(q.Event.PPID) == parent && q.Program.AskedPath() != "" {
				exits++
				if answer, _ := q.Program.Answer(); answer.Path != "" {
					named++
				}
			}
		}
	}
	t.Logf("%d of %d returns with asked_path, %d of them with exe_path", exits, programs, named)
	if exits != programs || named != programs {
		t.Errorf("returns %d, named %d, want %d", exits, named, programs)
	}

	// A cgroup whose one process is gone at once, as a unit that runs one short command: it is
	// named only when the reader comes before the end.
	sent = sent[:0]
	gone := map[int]bool{}
	for i := range programs {
		in, _ := group("system.slice/wafio-once" + strconv.Itoa(i) + ".service")
		cmd := command(in, ":")
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		gone[cmd.Process.Pid] = true
	}
	time.Sleep(time.Second)
	events, unnamed := 0, 0
	for _, q := range tm.DrainTraceBatch(0) {
		if gone[int(q.Event.PID)] {
			events++
			if unit, _ := tm.Unit(&q.Event); unit == "" {
				unnamed++
			}
		}
	}
	t.Logf("one-command cgroups: %d of %d events have no unit", unnamed, events)

	// cgroup v1 alone: the name=systemd path of the process, as the kernel writes it.
	legacy := filepath.Join(work, "name-systemd")
	if err := os.Mkdir(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("none", legacy, "cgroup", 0, "none,name=systemd"); err != nil {
		t.Fatalf("mount name=systemd: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(legacy, unix.MNT_DETACH) })
	dir := filepath.Join(legacy, "system.slice", "wafio-old.service")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Remove(dir)
		_ = os.Remove(filepath.Dir(dir))
	})
	sleep := exec.Command("/bin/sleep", "30")
	if err := sleep.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sleep.Process.Kill(); _ = sleep.Wait() })
	writeFile(t, filepath.Join(dir, "cgroup.procs"), strconv.Itoa(sleep.Process.Pid), 0o644)
	old := newUnitNames(filepath.Join(work, "no-cgroup2"), time.Hour)
	evt := TraceEvent{PID: uint32(sleep.Process.Pid), ProcessStartNs: 1, CgroupID: 1}
	old.learn("/proc", &evt)
	if unit, fresh := old.name(&evt); unit != "wafio-old.service" || fresh {
		t.Errorf("cgroup v1: unit %q, fresh %v", unit, fresh)
	}
}
