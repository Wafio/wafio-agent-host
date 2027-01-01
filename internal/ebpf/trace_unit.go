package ebpf

import (
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// unitNamesMax bounds the unit names kept, one for a cgroup.
	unitNamesMax = 4096
	// A cgroup is fresh for unitFresh from when it is first seen. Those there when the agent starts
	// are not new, unless the host has been up for less than unitFreshBoot. A command that PID 1
	// starts in one that is not fresh is fresh itself for as long, with the processes it starts.
	// A cgroup below that of a unit, such as one for each service of a user, is as fresh as the unit.
	unitFresh     = time.Minute
	unitFreshBoot = 5 * time.Minute
	// unitMissedAgain is how long a process that failed to name a cgroup is not read for it again.
	unitMissedAgain = time.Second
)

// unitNames tells the systemd unit a process runs in. It never walks the cgroup tree.
type unitNames struct {
	// fs is the cgroup2 mount, whose folders have the cgroup numbers of events as inodes.
	// "" on a host with cgroup v1 alone: there every process has one number.
	fs string
	// old is the highest cgroup number that is not new when unknown: those there when the agent
	// started, and those below one whose time was dropped to make room. Numbers only go up.
	old uint64

	mu      sync.Mutex
	known   map[unitKey]string // "": below no unit
	missed  map[unitKey]missedUnit
	first   map[uint64]int64       // of cgroups made since: the time of the first event seen
	started map[uint32]unitCommand // by process id
}

// missedUnit is the process that last failed to name a cgroup, and when.
type missedUnit struct {
	pid uint32
	at  int64
}

// unitCommand is a process that PID 1 started in a cgroup, fresh at the event times from and below to.
type unitCommand struct {
	cgroup, start uint64
	from, to      int64
}

func (c unitCommand) fresh(evt *TraceEvent) bool {
	return c.cgroup == evt.CgroupID && evt.TimestampNs >= c.from && evt.TimestampNs < c.to
}

// unitKey is a cgroup number, or a process where the numbers tell nothing.
type unitKey struct{ id, start uint64 }

// newUnitNames reads the cgroup tree at cgroupRoot once, for the cgroups a host up for uptime
// already has.
func newUnitNames(cgroupRoot string, uptime time.Duration) *unitNames {
	u := &unitNames{known: make(map[unitKey]string), missed: make(map[unitKey]missedUnit),
		first: make(map[uint64]int64), started: make(map[uint32]unitCommand)}
	for _, dir := range []string{cgroupRoot, filepath.Join(cgroupRoot, "unified")} {
		if _, err := os.Stat(filepath.Join(dir, "cgroup.controllers")); err == nil {
			u.fs = dir
			break
		}
	}
	if u.fs == "" || uptime < unitFreshBoot {
		return u
	}
	_ = filepath.WalkDir(u.fs, func(path string, d fs.DirEntry, err error) error {
		var st syscall.Stat_t
		if err == nil && d.IsDir() && syscall.Stat(path, &st) == nil {
			u.old = max(u.old, st.Ino)
		}
		return nil // a cgroup that went meanwhile does not matter
	})
	return u
}

// hostUptime is how long the host has run, forever when it cannot be told.
func hostUptime() time.Duration {
	data, err := os.ReadFile("/proc/uptime")
	up, _, _ := strings.Cut(string(data), " ")
	seconds, bad := strconv.ParseFloat(up, 64)
	if err != nil || bad != nil {
		return math.MaxInt64
	}
	return time.Duration(seconds * float64(time.Second))
}

func (u *unitNames) key(evt *TraceEvent) unitKey {
	if u.fs == "" {
		return unitKey{uint64(evt.PID), evt.ProcessStartNs}
	}
	return unitKey{id: evt.CgroupID}
}

// name is the unit of evt as learned before, "" when it has none or was never read, and
// whether evt is from a fresh cgroup, a command PID 1 started in it or a child of that command.
func (u *unitNames) name(evt *TraceEvent) (name string, fresh bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	first, seen := u.first[evt.CgroupID]
	return u.known[u.key(evt)], seen && evt.TimestampNs-first < int64(unitFresh) ||
		u.started[evt.PID].fresh(evt) || u.started[evt.PPID].fresh(evt)
}

// note keeps the times that make the cgroup or the process of evt fresh.
func (u *unitNames) note(evt *TraceEvent) {
	id := evt.CgroupID
	if _, seen := u.first[id]; !seen && id > u.old {
		u.see(id, evt.TimestampNs)
	}
	// systemd runs a stop or a reload in the cgroup the service has. The kernel marks what PID 1
	// forks, until it runs a program of its own; a process PID 1 only adopted has no mark.
	c, known := u.started[evt.PID]
	if known && c.start != evt.ProcessStartNs {
		delete(u.started, evt.PID) // another process has the number now
		c, known = unitCommand{}, false
	}
	switch {
	case evt.PPID == 1 && evt.ExeVerified && isExecEventType(evt.EventType):
		if !known || !c.fresh(evt) {
			c = unitCommand{cgroup: id, start: evt.ProcessStartNs, from: evt.TimestampNs}
		}
		c.to = evt.TimestampNs + int64(unitFresh)
		trimTo(u.started, unitNamesMax)
		u.started[evt.PID] = c
	case known && evt.EventType == TraceExit && evt.TID == evt.PID:
		c.to = min(c.to, evt.TimestampNs) // its number is free
		u.started[evt.PID] = c
	}
}

func (u *unitNames) see(id uint64, at int64) {
	if len(u.first) >= unitNamesMax {
		u.forgetLowest()
	}
	u.first[id] = at
}

// below makes the cgroup of evt as fresh as the one of its unit, which it is below.
func (u *unitNames) below(evt *TraceEvent, unit uint64) {
	at, seen := u.first[evt.CgroupID]
	if !seen {
		return
	}
	switch first, known := u.first[unit]; {
	case known:
		at = first
	case unit > u.old:
		u.see(unit, at)
	default:
		at = evt.TimestampNs - int64(unitFresh)
	}
	if evt.CgroupID > u.old {
		u.first[evt.CgroupID] = at
	}
}

// forgetLowest drops the time of the lowest cgroup number and takes all up to it for old, so
// that a full table makes no cgroup new again.
func (u *unitNames) forgetLowest() {
	lowest := uint64(math.MaxUint64)
	for id := range u.first {
		lowest = min(lowest, id)
	}
	delete(u.first, lowest)
	u.old = max(u.old, lowest)
}

// learn reads /proc for a cgroup it has not named: the process, else its parent. A cgroup
// number is never used again while the host runs, so a name stays right after the cgroup is gone.
func (u *unitNames) learn(procRoot string, evt *TraceEvent) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.fs != "" {
		u.note(evt)
	}
	key := u.key(evt)
	// Without numbers a process is read again when it execs: a login moves it first.
	if _, known := u.known[key]; known && (u.fs != "" || !isExecEventType(evt.EventType)) {
		return
	}
	if m, missed := u.missed[key]; missed && m.pid == evt.PID && evt.TimestampNs-m.at < int64(unitMissedAgain) {
		return
	}
	name, unit, ok := u.read(procRoot, evt.PID, evt.CgroupID)
	if !ok && evt.PPID > 1 {
		name, unit, ok = u.read(procRoot, evt.PPID, evt.CgroupID)
	}
	if !ok {
		trimTo(u.missed, unitNamesMax)
		u.missed[key] = missedUnit{evt.PID, evt.TimestampNs}
		return
	}
	trimTo(u.known, unitNamesMax)
	u.known[key] = name
	if unit != 0 {
		u.below(evt, unit)
	}
}

// read is the unit of pid, and the number of the unit's cgroup when that of pid is one below it. With
// cgroup2 the folder must have the number of the event, so a process that has moved since, or a process id
// used again, names nothing.
func (u *unitNames) read(procRoot string, pid uint32, cgroup uint64) (name string, unit uint64, ok bool) {
	data, err := ReadProcessFile(filepath.Join(procDir(procRoot, pid), "cgroup"))
	if err != nil {
		return "", 0, false
	}
	path, ok := cgroupPath(string(data), u.fs != "")
	if !ok {
		return "", 0, false
	}
	name = unitOfPath(path)
	if u.fs == "" {
		return name, 0, true
	}
	var st syscall.Stat_t
	if syscall.Stat(u.fs+path, &st) != nil || st.Ino != cgroup {
		return "", 0, false
	}
	if at := strings.Index(path+"/", "/"+name+"/"); name != "" && at+1+len(name) < len(path) {
		if syscall.Stat(u.fs+path[:at+1+len(name)], &st) == nil {
			unit = st.Ino
		}
	}
	return name, unit, true
}

// cgroupPath is the path in /proc/<pid>/cgroup of the cgroup2 hierarchy, or of name=systemd of cgroup v1.
func cgroupPath(data string, v2 bool) (string, bool) {
	for line := range strings.Lines(data) {
		// "<id>:<controllers>:<path>"; the path may hold colons.
		f := strings.SplitN(strings.TrimSuffix(line, "\n"), ":", 3)
		if len(f) == 3 && (v2 && f[0] == "0" && f[1] == "" || !v2 && f[1] == "name=systemd") {
			return f[2], true
		}
	}
	return "", false
}

var (
	loginScope = regexp.MustCompile(`^session-\d+\.scope$`)
	loginPath  = regexp.MustCompile(`^/user\.slice/user-\d+\.slice/session-\d+\.scope$`)
)

// unitOfPath is the outermost .service or .scope of a cgroup path: what lies below it is the
// unit's own to name. systemd puts units in slices alone, so what lies in any other folder, as the
// units of a container do, is no unit of the host. session-<n>.scope means a login, so one anywhere else than where logind
// puts a login's is sent with its folders.
func unitOfPath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if part == "" || strings.HasSuffix(part, ".slice") {
			continue
		}
		if !strings.HasSuffix(part, ".service") && !strings.HasSuffix(part, ".scope") {
			break
		}
		if loginScope.MatchString(part) && !loginPath.MatchString(path) {
			return strings.Trim(strings.Join(parts[:i+1], "/"), "/")
		}
		return part
	}
	return ""
}
