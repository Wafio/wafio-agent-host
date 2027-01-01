package ebpf

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeCgroups is a cgroup2 mount and a /proc made of plain files: a folder's inode stands for the
// cgroup number.
type fakeCgroups struct {
	t        *testing.T
	fs, proc string
}

func newFakeCgroups(t *testing.T, mountAt string) fakeCgroups {
	root := t.TempDir()
	f := fakeCgroups{t, filepath.Join(root, "cgroup"), filepath.Join(root, "proc")}
	f.write(filepath.Join(f.fs, mountAt, "cgroup.controllers"), "")
	return f
}

func (f fakeCgroups) write(path, data string) {
	f.t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(data), 0o644)); err != nil {
		f.t.Fatal(err)
	}
}

// group makes the folder of a cgroup below mountAt and returns its number.
func (f fakeCgroups) group(mountAt, path string) uint64 {
	f.t.Helper()
	dir := filepath.Join(f.fs, mountAt, path)
	var st syscall.Stat_t
	if err := errors.Join(os.MkdirAll(dir, 0o755), syscall.Stat(dir, &st)); err != nil {
		f.t.Fatal(err)
	}
	return st.Ino
}

// process writes /proc/<pid>/cgroup as a kernel with both hierarchies does.
func (f fakeCgroups) process(pid uint32, v2, v1 string) {
	f.write(filepath.Join(f.proc, strconv.Itoa(int(pid)), "cgroup"),
		"3:cpu,cpuacct:/elsewhere.service\n1:name=systemd:"+v1+"\n0::"+v2+"\n")
}

func (f fakeCgroups) gone(pid uint32) {
	if err := os.RemoveAll(filepath.Join(f.proc, strconv.Itoa(int(pid)))); err != nil {
		f.t.Fatal(err)
	}
}

func unitAfterLearn(u *unitNames, f fakeCgroups, evt TraceEvent) string {
	u.learn(f.proc, &evt)
	name, _ := u.name(&evt)
	return name
}

func TestUnitIsTheOutermostServiceOrScope(t *testing.T) {
	for path, want := range map[string]string{
		"/system.slice/cron.service":                                                "cron.service",
		"/system.slice/app.service/own/session-5.scope":                             "app.service",
		"/user.slice/user-1000.slice/user@1000.service/app.slice/session-999.scope": "user@1000.service",
		// Only logind puts a login there: the same name anywhere else is not one.
		"/system.slice/session-999.scope":                                  "system.slice/session-999.scope",
		"/user.slice/session-4.scope":                                      "user.slice/session-4.scope",
		"/user.slice/user-1000.slice/session-3.scope/below":                "user.slice/user-1000.slice/session-3.scope",
		"/user.slice/user-1000.slice/session-3.scope":                      "session-3.scope",
		"/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope":  "user@1000.service",
		"/system.slice/docker-0123456789ab.scope":                          "docker-0123456789ab.scope",
		"/kubepods.slice/kubepods-pod1.slice/cri-containerd-ab.scope/init": "cri-containerd-ab.scope",
		"/docker/0123456789ab":                                             "", // cgroupfs driver: no unit
		// What a container has below its own folder is no unit of the host.
		"/lxc.payload.c1/system.slice/cron.service":                      "",
		"/docker/0123456789ab/system.slice/cron.service":                 "",
		"/docker/0123456789ab/init.scope":                                "",
		"/lxc.payload.c1/user.slice/user-0.slice/session-1.scope":        "",
		"/system.slice/own/cron.service":                                 "",
		"/init.scope":                                                    "init.scope",
		"/system.slice/system-getty.slice/getty@tty1.service":            "getty@tty1.service",
		"/machine.slice/machine-c1.scope/payload/system.slice/a.service": "machine-c1.scope",
		"/": "",
	} {
		if got := unitOfPath(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// The cgroup file of a process in a container, by who made its cgroup.
func TestUnitOfAContainer(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 4)
	for _, c := range []struct{ name, path, want string }{
		{"docker, systemd", "/system.slice/docker-" + id + ".scope", "docker-" + id + ".scope"},
		{"docker, cgroupfs", "/docker/" + id, ""},
		{"docker, cgroupfs, below a slice", "/apps.slice/" + id, ""},
		{"docker, cgroupfs, systemd inside", "/docker/" + id + "/system.slice/cron.service", ""},
		{"kubernetes, systemd", "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/cri-containerd-" + id + ".scope", "cri-containerd-" + id + ".scope"},
		{"kubernetes, cgroupfs", "/kubepods/burstable/pod1/" + id, ""},
		{"containerd", "/default/" + id, ""},
		{"podman, systemd", "/machine.slice/libpod-" + id + ".scope/container", "libpod-" + id + ".scope"},
		{"podman, cgroupfs", "/libpod_parent/libpod-" + id, ""},
		{"lxc", "/lxc.payload.c1/system.slice/cron.service", ""},
	} {
		for _, v2 := range []bool{false, true} {
			data := "5:memory:/other.slice/other.service\n1:name=systemd:" + c.path + "\n0::/other.service\n"
			if v2 {
				data = "0::" + c.path + "\n"
			}
			path, ok := cgroupPath(data, v2)
			if got := unitOfPath(path); !ok || got != c.want {
				t.Errorf("%s, cgroup v2 %v: %q, want %q", c.name, v2, got, c.want)
			}
		}
	}
}

func TestUnitNamesByCgroupNumber(t *testing.T) {
	for _, mountAt := range []string{"", "unified"} { // unified and hybrid
		f := newFakeCgroups(t, mountAt)
		u := newUnitNames(f.fs, time.Hour)
		cron := f.group(mountAt, "system.slice/cron.service")
		web := f.group(mountAt, "system.slice/web.service")
		f.process(10, "/system.slice/cron.service", "/system.slice/cron.service")
		evt := TraceEvent{CgroupID: cron, PID: 10, PPID: 1}
		if got := unitAfterLearn(u, f, evt); got != "cron.service" {
			t.Fatalf("mount %q: %q, want cron.service", mountAt, got)
		}
		// The cgroup and its processes are gone: the number still says which unit it was.
		f.gone(10)
		if got := unitAfterLearn(u, f, TraceEvent{CgroupID: cron, PID: 99}); got != "cron.service" {
			t.Errorf("after the process went: %q", got)
		}
		// A process gone before it was read is named by its parent.
		f.process(20, "/system.slice/web.service", "/")
		if got := unitAfterLearn(u, f, TraceEvent{CgroupID: web, PID: 21, PPID: 20}); got != "web.service" {
			t.Errorf("by the parent: %q", got)
		}
	}
}

// A process that moved since, or whose number another one has now, names nothing, and nothing
// is kept for the cgroup until a process shows it.
func TestUnitNamesNeedTheCgroupNumber(t *testing.T) {
	f := newFakeCgroups(t, "")
	u := newUnitNames(f.fs, time.Hour)
	old := f.group("", "system.slice/ssh.service")
	f.group("", "user.slice/session-4.scope")
	f.process(30, "/user.slice/session-4.scope", "/")
	f.process(1, "/system.slice/ssh.service", "/")
	evt := TraceEvent{CgroupID: old, PID: 30, PPID: 1, TimestampNs: 1} // PID 1 is never asked as a parent
	if got := unitAfterLearn(u, f, evt); got != "" || len(u.known) != 0 {
		t.Fatalf("moved process: %q, kept %v", got, u.known)
	}
	// The same process is not read for that cgroup again within a second, another one is.
	f.process(30, "/system.slice/ssh.service", "/")
	if got := unitAfterLearn(u, f, evt); got != "" {
		t.Errorf("read again: %q", got)
	}
	later := evt
	later.TimestampNs += int64(time.Second)
	if got := unitAfterLearn(u, f, later); got != "ssh.service" {
		t.Errorf("a second later: %q", got)
	}
	clear(u.known)
	u.missed[u.key(&evt)] = missedUnit{30, 1}
	f.process(31, "/system.slice/ssh.service", "/")
	evt.PID = 31
	if got := unitAfterLearn(u, f, evt); got != "ssh.service" {
		t.Errorf("shown later: %q", got)
	}
}

// Without cgroup2 every event has one cgroup number: the name=systemd path of the process is read,
// and again when it execs.
func TestUnitNamesWithCgroupV1(t *testing.T) {
	f := newFakeCgroups(t, "somewhere/else")
	u := newUnitNames(f.fs, time.Hour)
	if u.fs != "" {
		t.Fatalf("mount %q found", u.fs)
	}
	f.process(40, "/", "/system.slice/sshd.service")
	open := TraceEvent{EventType: TraceOpen, CgroupID: 1, PID: 40, ProcessStartNs: 5}
	if got := unitAfterLearn(u, f, open); got != "sshd.service" {
		t.Fatalf("%q, want sshd.service", got)
	}
	f.process(40, "/", "/user.slice/user-1000.slice/session-9.scope") // PAM moves a login
	if got := unitAfterLearn(u, f, open); got != "sshd.service" {
		t.Errorf("a later open read the process again: %q", got)
	}
	exec := open
	exec.EventType = TraceExecve
	if got := unitAfterLearn(u, f, exec); got != "session-9.scope" {
		t.Errorf("after the exec: %q", got)
	}
	f.gone(40)
	if got := unitAfterLearn(u, f, exec); got != "session-9.scope" {
		t.Errorf("an exec of a gone process: %q", got)
	}
}

// A cgroup made while the agent runs is fresh for a minute from its first event. One that was
// there before is not, unless the host has only just booted.
func TestUnitFresh(t *testing.T) {
	f := newFakeCgroups(t, "")
	before := f.group("", "system.slice/before.service")
	f.process(60, "/system.slice/before.service", "/")
	for _, uptime := range []time.Duration{time.Hour, 4 * time.Minute} {
		u := newUnitNames(f.fs, uptime)
		booted := uptime < unitFreshBoot
		fresh := func(cgroup uint64, pid uint32, after time.Duration) bool {
			evt := TraceEvent{CgroupID: cgroup, PID: pid, TimestampNs: int64(after)}
			u.learn(f.proc, &evt)
			_, is := u.name(&evt)
			return is
		}
		if got := fresh(before, 60, 0); got != booted {
			t.Errorf("up %s, a unit from before: fresh %v", uptime, got)
		}
		name := "system.slice/after" + strconv.Itoa(int(uptime)) + ".service"
		after := f.group("", name)
		f.process(61, "/"+name, "/")
		for _, c := range []struct {
			at   time.Duration
			want bool
		}{{time.Hour, true}, {time.Hour + 59*time.Second, true}, {time.Hour + time.Minute, false}} {
			if got := fresh(after, 61, c.at); got != c.want {
				t.Errorf("up %s, a unit made since, event at %s: fresh %v", uptime, c.at, got)
			}
		}
	}
}

// The systemd of a user makes a cgroup below its own for each service, at any time. They are as fresh as
// the unit they are below, not as they are themselves.
func TestUnitFreshBelowAUnit(t *testing.T) {
	const user = "user.slice/user-1000.slice/"
	f := newFakeCgroups(t, "")
	f.group("", user+"user@1000.service")
	u := newUnitNames(f.fs, time.Hour)
	pid := uint32(70)
	fresh := func(path string, at time.Duration) bool {
		t.Helper()
		pid++
		f.process(pid, "/"+path, "/")
		evt := TraceEvent{CgroupID: f.group("", path), PID: pid, TimestampNs: int64(at)}
		if name := unitAfterLearn(u, f, evt); !strings.HasPrefix(name, "user@") {
			t.Fatalf("unit %q", name)
		}
		_, is := u.name(&evt)
		return is
	}
	for _, c := range []struct {
		path string
		at   time.Duration
		want bool
	}{
		{"user@1000.service/app.slice/job.service", 2 * time.Hour, false}, // of a systemd from before
		{"user@1000.service/app.slice/job.service", 2*time.Hour + time.Second, false},
		{"user@1001.service/init.scope", 3 * time.Hour, true},
		{"user@1001.service/app.slice/early.service", 3*time.Hour + 30*time.Second, true},
		{"user@1001.service/app.slice/early.service", 3*time.Hour + 70*time.Second, false},
		{"user@1001.service/app.slice/late.service", 4 * time.Hour, false},
		{"user@1001.service/init.scope", 4 * time.Hour, false},
	} {
		if got := fresh(user+c.path, c.at); got != c.want {
			t.Errorf("%s at %s: fresh %v", c.path, c.at, got)
		}
	}
}

// A stop or a reload runs in the cgroup the service has: PID 1 forks it, and the kernel marks it
// until it runs a program of its own. Fresh are that command and the processes it starts, not the
// service around them.
func TestUnitFreshWhenPID1StartsACommand(t *testing.T) {
	f := newFakeCgroups(t, "")
	web := f.group("", "system.slice/web.service")
	other := f.group("", "system.slice/other.service")
	f.process(70, "/system.slice/web.service", "/")
	for name, c := range map[string]struct {
		event TraceEvent
		want  bool
	}{
		"a command of PID 1":         {TraceEvent{EventType: TraceExecve, PPID: 1, ExeVerified: true}, true},
		"and by descriptor":          {TraceEvent{EventType: TraceExecveat, PPID: 1, ExeVerified: true}, true},
		"a process PID 1 adopted":    {TraceEvent{EventType: TraceExecve, PPID: 1}, false},
		"a child of a marked daemon": {TraceEvent{EventType: TraceExecve, PPID: 60, ExeVerified: true}, false},
		"a daemon that only opens":   {TraceEvent{EventType: TraceOpen, PPID: 1, ExeVerified: true}, false},
	} {
		u := newUnitNames(f.fs, time.Hour)
		at := func(after time.Duration, evt TraceEvent) bool {
			evt.TimestampNs = int64(after)
			if evt.CgroupID == 0 {
				evt.CgroupID = web
			}
			u.learn(f.proc, &evt)
			_, fresh := u.name(&evt)
			return fresh
		}
		command := c.event
		command.PID, command.TID, command.ProcessStartNs = 70, 70, 7
		if got := at(time.Hour, command); got != c.want {
			t.Errorf("%s: fresh %v", name, got)
		}
		does := TraceEvent{EventType: TraceOpen, PID: 70, PPID: 1, ProcessStartNs: 7}
		child := TraceEvent{EventType: TraceExecve, PID: 71, PPID: 70, ProcessStartNs: 8}
		for what, e := range map[string]TraceEvent{"itself": does, "its child": child} {
			if got := at(time.Hour+59*time.Second, e); got != c.want {
				t.Errorf("%s: %s: fresh %v", name, what, got)
			}
			if at(time.Hour+time.Minute, e) || at(time.Hour-time.Second, e) {
				t.Errorf("%s: %s: fresh a minute after it, or before it", name, what)
			}
		}
		for what, e := range map[string]TraceEvent{
			"a program already in the service":   {EventType: TraceExecve, PID: 80, PPID: 50, ProcessStartNs: 3},
			"another child of PID 1":             {EventType: TraceExecve, PID: 50, PPID: 1, ProcessStartNs: 2},
			"a child of the command's child":     {EventType: TraceExecve, PID: 72, PPID: 71, ProcessStartNs: 9},
			"a child that is in another service": {EventType: TraceExecve, PID: 73, PPID: 70, ProcessStartNs: 9, CgroupID: other},
		} {
			if at(time.Hour+time.Second, e) {
				t.Errorf("%s: %s is fresh", name, what)
			}
		}
		// A second program within the minute takes nothing from what waits since the first.
		at(time.Hour+30*time.Second, command)
		if early, late := at(time.Hour+time.Second, does), at(time.Hour+89*time.Second, does); early != c.want || late != c.want {
			t.Errorf("%s: after a second program: fresh %v and %v", name, early, late)
		}
		// Its number is free when it has ended.
		exit := TraceEvent{EventType: TraceExit, PID: 70, TID: 70, PPID: 1, ProcessStartNs: 7}
		at(time.Hour+40*time.Second, exit)
		if early, late := at(time.Hour+39*time.Second, child), at(time.Hour+41*time.Second, child); early != c.want || late {
			t.Errorf("%s: a child before and after its end: fresh %v and %v", name, early, late)
		}
		at(time.Hour+50*time.Second, command)
		again := does
		again.ProcessStartNs = 99
		if at(time.Hour+51*time.Second, again) || at(time.Hour+52*time.Second, child) {
			t.Errorf("%s: another process with its number is fresh, or a child of that one", name)
		}
	}
}

// A full table of new cgroups makes none of them new again.
func TestUnitFreshWhenTheTableIsFull(t *testing.T) {
	f := newFakeCgroups(t, "")
	u := newUnitNames(f.fs, time.Hour)
	fresh := func(cgroup uint64, after time.Duration) bool {
		evt := TraceEvent{CgroupID: cgroup, PID: 99999, TimestampNs: int64(after)}
		u.learn(f.proc, &evt)
		_, is := u.name(&evt)
		return is
	}
	base := u.old + 1
	for i := range unitNamesMax + 1 {
		if !fresh(base+uint64(i), time.Hour) {
			t.Fatalf("cgroup %d of %d is not fresh when it is new", i+1, unitNamesMax+1)
		}
	}
	if len(u.first) != unitNamesMax {
		t.Fatalf("%d times kept, at most %d", len(u.first), unitNamesMax)
	}
	for i := range unitNamesMax + 1 {
		if fresh(base+uint64(i), 2*time.Hour) {
			t.Fatalf("cgroup %d is fresh again an hour later: the table was full", i+1)
		}
	}
	if !fresh(base+uint64(unitNamesMax)+1, 2*time.Hour) {
		t.Error("a new one after it is not fresh")
	}
}

func TestUnitNamesAreBounded(t *testing.T) {
	f := newFakeCgroups(t, "")
	u := newUnitNames(f.fs, time.Hour)
	f.process(50, "/system.slice/a.service", "/")
	for i := range unitNamesMax + 100 {
		u.known[unitKey{id: uint64(i) + 1<<40}] = "old.service"
		if i < unitNamesMax {
			continue
		}
		break
	}
	a := f.group("", "system.slice/a.service")
	if got := unitAfterLearn(u, f, TraceEvent{CgroupID: a, PID: 50}); got != "a.service" || len(u.known) > unitNamesMax {
		t.Fatalf("%q, %d names kept, at most %d", got, len(u.known), unitNamesMax)
	}
	for i := range uint32(unitNamesMax + 100) {
		u.note(&TraceEvent{EventType: TraceExecve, PID: i + 2, PPID: 1, ExeVerified: true, CgroupID: 1})
	}
	if len(u.started) > unitNamesMax {
		t.Fatalf("%d started commands kept, at most %d", len(u.started), unitNamesMax)
	}
}

func BenchmarkUnitName(b *testing.B) {
	u := newUnitNames("/sys/fs/cgroup", time.Hour)
	self := TraceEvent{CgroupID: 1, PID: uint32(os.Getpid())}
	u.known[u.key(&self)] = "bench.service"
	b.Run("known", func(b *testing.B) {
		for b.Loop() {
			u.learn("/proc", &self)
			_, _ = u.name(&self)
		}
	})
	// A cgroup that cannot be named: its process and parent are read once.
	unknown := TraceEvent{CgroupID: 1 << 60, PID: uint32(os.Getpid()), PPID: uint32(os.Getppid())}
	b.Run("unnamed", func(b *testing.B) {
		for b.Loop() {
			clear(u.missed)
			u.learn("/proc", &unknown)
		}
	})
	var st syscall.Stat_t
	data, err := os.ReadFile("/proc/self/cgroup")
	path, ok := cgroupPath(string(data), true)
	if err != nil || !ok || syscall.Stat(u.fs+path, &st) != nil {
		b.Skip("no cgroup2 here")
	}
	own := TraceEvent{CgroupID: st.Ino, PID: uint32(os.Getpid())}
	b.Run("first of a cgroup", func(b *testing.B) {
		for b.Loop() {
			clear(u.known)
			u.learn("/proc", &own)
		}
	})
	// Every new cgroup searches a full table for the one to drop.
	b.Run("new, table full", func(b *testing.B) {
		u := newUnitNames("/sys/fs/cgroup", time.Hour)
		evt := TraceEvent{CgroupID: 1 << 40}
		for range unitNamesMax {
			evt.CgroupID++
			u.note(&evt)
		}
		for b.Loop() {
			evt.CgroupID++
			u.note(&evt)
		}
	})
	b.Run("at start", func(b *testing.B) {
		for b.Loop() {
			newUnitNames("/sys/fs/cgroup", time.Hour)
		}
	})
}
