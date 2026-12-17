// Package proc reads what the lab samples of the agent process: CPU time and
// memory from /proc, and the CPU accounting of its cgroup.
package proc

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// TicksPerSec is USER_HZ, the unit of utime and stime in /proc/<pid>/stat.
const TicksPerSec = 100

// CPU is the CPU time a process has used, in clock ticks.
type CPU struct{ User, Sys uint64 }

// Total is user plus system time.
func (c CPU) Total() uint64 { return c.User + c.Sys }

// Mem is the memory and thread count of /proc/<pid>/status.
type Mem struct {
	RSSKB   uint64 `json:"rss_kb"`
	HWMKB   uint64 `json:"hwm_kb"`
	Threads int    `json:"threads"`
}

// Cgroup is the CPU accounting of a cgroup v2 directory (cpu.stat).
type Cgroup struct {
	UsageUs     uint64 `json:"usage_us"`
	NrThrottled uint64 `json:"nr_throttled"`
	ThrottledUs uint64 `json:"throttled_us"`
}

// ReadCPU parses utime and stime of /proc/<pid>/stat. The command name sits
// in parentheses and may hold spaces, so the fields are counted after the
// last closing parenthesis.
func ReadCPU(pid int) (CPU, error) {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return CPU{}, err
	}
	end := bytes.LastIndexByte(raw, ')')
	if end < 0 {
		return CPU{}, errors.New("proc stat: no command field")
	}
	// After ")" the fields start at "state" (field 3): utime and stime are 14 and 15.
	f := strings.Fields(string(raw[end+1:]))
	if len(f) < 13 {
		return CPU{}, fmt.Errorf("proc stat: %d fields after the command", len(f))
	}
	user, err1 := strconv.ParseUint(f[11], 10, 64)
	sys, err2 := strconv.ParseUint(f[12], 10, 64)
	if err := errors.Join(err1, err2); err != nil {
		return CPU{}, err
	}
	return CPU{User: user, Sys: sys}, nil
}

// ReadMem parses VmRSS, VmHWM and Threads of /proc/<pid>/status.
func ReadMem(pid int) (Mem, error) {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return Mem{}, err
	}
	defer func() { _ = f.Close() }()
	var m Mem
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		key, val, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		n, _ := strconv.ParseUint(strings.Fields(val + " 0")[0], 10, 64)
		switch key {
		case "VmRSS":
			m.RSSKB = n
		case "VmHWM":
			m.HWMKB = n
		case "Threads":
			m.Threads = int(n)
		}
	}
	return m, sc.Err()
}

// ReadCgroup parses cpu.stat of the cgroup directory dir.
func ReadCgroup(dir string) (Cgroup, error) {
	raw, err := os.ReadFile(dir + "/cpu.stat")
	if err != nil {
		return Cgroup{}, err
	}
	var c Cgroup
	for _, line := range strings.Split(string(raw), "\n") {
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		n, _ := strconv.ParseUint(val, 10, 64)
		switch key {
		case "usage_usec":
			c.UsageUs = n
		case "nr_throttled":
			c.NrThrottled = n
		case "throttled_usec":
			c.ThrottledUs = n
		}
	}
	return c, nil
}

// ResetPeak sets the high-water mark of the resident set (VmHWM) back to the
// current size, so the next reading is the peak of the window that follows.
func ResetPeak(pid int) error {
	return os.WriteFile("/proc/"+strconv.Itoa(pid)+"/clear_refs", []byte("5"), 0o200)
}

// ReadSteal returns the CPU time the host took from this guest, in clock
// ticks, from the first line of /proc/stat.
func ReadSteal() (uint64, error) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, err
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	// cpu user nice system idle iowait irq softirq steal ...
	f := strings.Fields(line)
	if len(f) < 9 || f[0] != "cpu" {
		return 0, errors.New("proc stat: no steal column")
	}
	return strconv.ParseUint(f[8], 10, 64)
}
