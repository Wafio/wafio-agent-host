//go:build linux && amd64

package ebpf

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// A policy with full coverage on a directory matches every open of a file in it: behind a
// link, of a 32-bit program, through io_uring, by a file handle, by a call that opens a
// file for the kernel and while no open can wait, and the open of a fanotify event. The log
// entry names the path the program used, where an event has it, and the file. A policy
// without full coverage matches as before, and without a policy nothing is added.
func TestKernelOpenedFile(t *testing.T) {
	tm, dir := openedFileLab(t, TraceManagerConfig{})
	file := filepath.Join(dir, "watched", "f")
	reached, seen := " [reached "+file+"]", "Opened "+file+" (read) [seen when the kernel opened the file]"
	unasked := "Opened " + file + " (read) [opened by the kernel, no call named the file]"
	// An overlay with the watched path in a layer, as a container has it: what the overlay
	// opens below its own file is no open of the program.
	layer, over := filepath.Join(dir, "layer"), filepath.Join(dir, "watched", "over")
	long := filepath.Join(filepath.Dir(file), strings.Repeat("n", 255))
	writeFile(t, long, "", 0o644)
	writeFile(t, filepath.Join(layer, file), "", 0o644)
	writeFile(t, filepath.Join(layer, dir, "watched", "sub", "f"), "", 0o644)
	if err := errors.Join(os.Mkdir(over, 0o755), unix.Mount("overlay", over, "overlay", unix.MS_RDONLY, "lowerdir="+layer+":"+dir+"/link")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Unmount(over, unix.MNT_DETACH) })
	opens := map[string]string{ // how: what the entry says
		"link":     "Opened " + dir + "/link/f (read)" + reached,
		"relative": "Opened link/f (read)" + reached,
		"32-bit":   seen,
		"overlay":  strings.Replace(seen, file, over+file, 1),
		"layers":   strings.Replace(seen, file, over+filepath.Dir(file)+"/sub", 1),
		"uring":    seen,
		"worker":   seen,
		"handle":   seen,
		"acct":     strings.Replace(seen, "(read)", "(write)", 1),
		"fanotify": unasked,
		"scanner":  unasked,
		"exec":     "",
		"pipe":     "",
		"chroot":   "Opened /f (read)" + reached,
		"long":     "Opened " + long[:255] + " (read) [seen when the kernel opened the file]",
		"late":     "Opened /dev/null (read) [path read at exit] [reached " + filepath.Join(dir, "watched", "fifo") + "]",
	}
	policy := EnforcementPolicy{ID: 7, Name: "watched", Enabled: true, Action: "alert", EventTypes: []string{"openat"}, MatchFilename: filepath.Dir(file) + "/"}
	full := policy
	full.EnforcementCoverage = "full"
	entries := func(how string) []string {
		t.Helper()
		pid := openedFileHelper(t, tm, dir, how)
		var got []string
		for _, e := range tm.GetEnforcementLog(100) {
			if e.Event.PID == pid {
				got = append(got, e.Event.Description)
			}
		}
		return got
	}
	for _, step := range []struct {
		name     string
		policies []EnforcementPolicy
	}{
		{"no policy", nil}, {"as stored", []EnforcementPolicy{policy}}, {"full coverage", []EnforcementPolicy{full}},
		{"no policy again", nil}, {"full coverage again", []EnforcementPolicy{full}},
	} {
		if err := tm.ReplacePolicies(step.policies); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(step.name, "full") {
			checkProbesOnDemand(t, tm, step.name, nil)
		}
		if st := tm.Status(); st.Probes != st.ExpectedProbes {
			t.Errorf("%s: %d of %d probes, missing %v", step.name, st.Probes, st.ExpectedProbes, st.MissingProbes)
		}
		since := time.Now().UnixNano()
		for how, want := range opens {
			if !strings.HasPrefix(step.name, "full") {
				want = ""
			}
			if got := entries(how); len(got) > 1 || strings.Join(got, "") != want {
				t.Errorf("%s, %s: %q, want %q", step.name, how, got, want)
			}
		}
		named := slices.ContainsFunc(tm.FilterRecentEvents("file", 0, 2000), func(e TraceEvent) bool {
			return e.TimestampNs >= since && (strings.Contains(e.Description, "[reached ") || strings.Contains(e.Description, "[seen when "))
		})
		if named != strings.HasPrefix(step.name, "full") {
			t.Errorf("%s: an event with the path of the file: %t", step.name, named)
		}
	}

	// A dying process writes its core.
	const pattern = "/proc/sys/kernel/core_pattern"
	before, err := os.ReadFile(pattern)
	if err := errors.Join(err, os.WriteFile(pattern, []byte(filepath.Dir(file)+"/core"), 0)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.WriteFile(pattern, before, 0) })
	dying := exec.Command("/bin/sh", "-c", "ulimit -c unlimited; kill -ABRT $$")
	_ = dying.Run()
	var core []string
	for deadline := time.Now().Add(10 * time.Second); len(core) == 0 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		for _, e := range tm.GetEnforcementLog(100) {
			if e.Event.PID == uint32(dying.Process.Pid) {
				core = append(core, e.Event.Description)
			}
		}
	}
	if len(core) != 1 || !strings.HasPrefix(core[0], "Opened "+filepath.Dir(file)+"/core") || !strings.HasSuffix(core[0], "[opened by the kernel, no call named the file]") {
		t.Errorf("core dump: %q", core)
	}

	// A handle opens a file whose name is not in memory, and its descriptor opens it again.
	got := entries("nameless")
	slices.Sort(got)
	const nameless = " [the path of the file is not known]"
	if len(got) != 2 || !strings.HasPrefix(got[1], "Opened /proc/self/fd/") || !strings.HasSuffix(got[1], " (read)"+nameless) ||
		got[0] != "Opened  (read) [seen when the kernel opened the file]"+nameless {
		t.Errorf("a file without a path: %q", got)
	}
	deep := filepath.Join(dir, strings.Repeat("d/", 70), "f")
	writeFile(t, deep, "", 0o644)
	if got, want := entries("deep"), "Opened "+deep+" (read)"+nameless; !slices.Equal(got, []string{want}) {
		t.Errorf("a file below 70 directories: %q, want %q", got, want)
	}

	// Every place of the waiting opens is taken.
	value := make([]byte, tm.openPendingMap.ValueSize())
	var taken []uint64
	for key := ^uint64(0); ; key-- {
		if err := tm.openPendingMap.Update(key, value, cebpf.UpdateNoExist); err != nil {
			break
		}
		taken = append(taken, key)
	}
	got = entries("link")
	for _, key := range taken {
		_ = tm.openPendingMap.Delete(key)
	}
	if !slices.Equal(got, []string{seen}) {
		t.Errorf("no place to wait (%d taken): %q, want %q", len(taken), got, seen)
	}
}

// From any working directory a policy with full coverage matches the file behind a relative
// path, and one with standard coverage matches what it matches alone. The kernel records a
// directory of 16 names of up to 63 bytes; a mount point takes the place of one.
func TestKernelOpenedFileFromAnyDirectory(t *testing.T) {
	tm, dir := openedFileLab(t, TraceManagerConfig{})
	watched := filepath.Join(dir, "watched")
	var dirs []string
	add := func(dir string) {
		if err := errors.Join(os.MkdirAll(dir, 0o755), os.Symlink(watched, filepath.Join(dir, "link"))); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "own"), "", 0o644)
		dirs = append(dirs, dir)
	}
	mounted := filepath.Join(dir, "mounted", "d", "d", "d")
	for _, chain := range []string{"plain", "mounted"} {
		at := filepath.Join(dir, chain)
		for depth := range 41 {
			if depth > 0 {
				at = filepath.Join(at, "d")
			}
			if at == mounted {
				if err := errors.Join(os.Mkdir(at, 0o755), unix.Mount("tmpfs", at, "tmpfs", 0, "")); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = unix.Unmount(mounted, unix.MNT_DETACH) })
			}
			add(at)
			for _, length := range []int{62, 63, 64, 255} {
				add(filepath.Join(at, strings.Repeat("n", length)))
			}
			add(filepath.Join(at, strings.Repeat("n", 64), "d"))
		}
	}

	cmd := openedFileCommand(testBinary(t), dir, "directories")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = errors.Join(stdin.Close(), cmd.Wait()) })
	pid, last := uint32(cmd.Process.Pid), int64(0)
	full := EnforcementPolicy{ID: 7, Name: "watched", Enabled: true, Action: "alert", EventTypes: []string{"openat"}, MatchFilename: watched + "/", EnforcementCoverage: "full"}
	entries := func(i int, more ...EnforcementPolicy) (got []string) {
		t.Helper()
		own := EnforcementPolicy{ID: 1, Name: "own", Enabled: true, Action: "alert", EventTypes: []string{"openat"}, MatchFilename: dirs[i] + "/own"}
		if err := tm.ReplacePolicies(append(more, own)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(stdin, dirs[i]+"\n"); err != nil {
			t.Fatal(err)
		}
		end := int64(0)
		for deadline := time.Now().Add(10 * time.Second); end == 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the last open of the helper left no event", dirs[i])
			}
			for _, e := range tm.FilterRecentEvents("file", 0, 20) {
				if e.PID == pid && e.TimestampNs > last && e.Filename == filepath.Join(dir, "end") {
					end = e.TimestampNs
				}
			}
		}
		for _, e := range tm.GetEnforcementLog(100) {
			if e.Event.PID == pid && e.Event.TimestampNs > last {
				got = append(got, fmt.Sprintf("%s: %s, %s", e.PolicyName, e.Event.Filename, e.Event.Description))
			}
		}
		last = end
		slices.Sort(got)
		return got
	}
	want := func(i int) string { return "own: " + dirs[i] + "/own, Opened own (read)" }
	for i := range dirs {
		if got := entries(i); !slices.Equal(got, []string{want(i)}) {
			t.Errorf("%s: %q, want %q", dirs[i], got, want(i))
		}
	}
	for i := range dirs {
		reached := "watched: " + dirs[i] + "/link/f, Opened link/f (read) [reached " + watched + "/f]"
		if got := entries(i, full); !slices.Equal(got, []string{want(i), reached}) {
			t.Errorf("beside full coverage, %s: %q, want %q and %q", dirs[i], got, want(i), reached)
		}
	}
}

// The path of the file is right for a directory name of every length: the kernel keeps a
// short one in the directory entry and a long one elsewhere.
func TestKernelOpenedFileNames(t *testing.T) {
	tm, dir := openedFileLab(t, TraceManagerConfig{})
	names := filepath.Join(dir, "names")
	if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 7, Name: "names", Enabled: true, Action: "alert", EventTypes: []string{"openat"},
		MatchFilename: names + "/", EnforcementCoverage: "full"}}); err != nil {
		t.Fatal(err)
	}
	var directories strings.Builder
	var got, want []string
	for length := 1; length <= 255; length++ {
		from, file := filepath.Join(dir, "from", strconv.Itoa(length)), filepath.Join(names, strings.Repeat("abcdefghijklmnopqrstuvwxyz", 10)[:length], "f")
		writeFile(t, file, "", 0o644)
		writeFile(t, filepath.Join(from, "own"), "", 0o644)
		if err := os.Symlink(filepath.Dir(file), filepath.Join(from, "link")); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(&directories, from)
		want = append(want, "Opened link/f (read) [reached "+file[:min(len(file), 255)]+"]")
	}
	cmd := openedFileCommand(testBinary(t), dir, "directories")
	cmd.Stdin = strings.NewReader(directories.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for deadline := time.Now().Add(10 * time.Second); len(got) < len(want) && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		got = nil
		for _, e := range tm.GetEnforcementLog(2 * len(want)) {
			got = append(got, e.Event.Description)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%d entries, want %d: %q", len(got), len(want), got)
	}
}

// A Kill policy with full coverage kills for a file behind a link, also while the open of
// a FIFO still waits, and for one opened by a handle or by io_uring, in whatever call the
// kernel runs that. It does not kill a protected process, and not one that a fanotify event
// brings the file to.
func TestKernelOpenedFileKills(t *testing.T) {
	const guarded = "/wafio-guarded" // a protected program has to be where only root can write
	tm, dir := openedFileLab(t, TraceManagerConfig{ProtectedExePaths: []string{guarded}})
	image, err := os.ReadFile(testBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Chown("/", 0, 0), os.Chmod("/", 0o755)); err != nil { // the lab's belongs to who built it
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(guarded) })
	writeFile(t, guarded, string(image), 0o755)
	for _, severity := range []string{"info", "high"} {
		watched := filepath.Join(dir, "watched") + "/"
		if severity == "high" {
			watched = "" // the severity of /etc/shadow alone
		}
		if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 7, Name: "watched", Enabled: true, Action: "kill", KillAcknowledged: true,
			EventTypes: []string{"openat"}, MatchFilename: watched, MinSeverity: severity, EnforcementCoverage: "full"}}); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			program, how string
			action       string
			marked       string
		}{
			{testBinary(t), "link", "kill", " [reached "},
			{testBinary(t), "fifo", "kill", " [reached "},
			{testBinary(t), "handle", "kill", " [seen when the kernel opened "},
			{testBinary(t), "wait", "kill", " [seen when the kernel opened "},
			{testBinary(t), "register", "kill", " [seen when the kernel opened "},
			{testBinary(t), "read", "kill", " [seen when the kernel opened "},
			{testBinary(t), "exec-ring", "kill", " [seen when the kernel opened "},
			{testBinary(t), "traced", "kill", " [seen when the kernel opened "},
			{guarded, "link", "", " [reached "},
			{testBinary(t), "fanotify", "alert", " [opened by the kernel, "},
			{testBinary(t), "scanner", "alert", " [opened by the kernel, "},
		} {
			killed := tc.action == "kill"
			if severity == "high" {
				if tc.how != "link" {
					continue
				}
				tc.how = "shadow"
			}
			cmd := openedFileCommand(tc.program, dir, tc.how+",wait")
			stdin, err := cmd.StdinPipe() // the helper waits for its end
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pid := uint32(cmd.Process.Pid)
			entry := func() *EnforcementLogEntry {
				for _, e := range tm.GetEnforcementLog(100) {
					if e.Event.PID == pid && (e.Success || e.FailureReason != "") {
						return &e
					}
				}
				return nil
			}
			for deadline := time.Now().Add(10 * time.Second); entry() == nil && time.Now().Before(deadline); {
				time.Sleep(10 * time.Millisecond)
			}
			_ = stdin.Close()
			if !killed {
				if err := cmd.Wait(); err != nil {
					t.Errorf("%s, %s: the process: %v", severity, tc.how, err)
				}
			} else {
				ended := make(chan error, 1)
				go func() { ended <- cmd.Wait() }()
				select {
				case <-ended:
				case <-time.After(10 * time.Second):
					_ = cmd.Process.Kill()
					<-ended
					t.Errorf("%s, %s: the process still waits in its open", severity, tc.how)
				}
				if status, _ := cmd.ProcessState.Sys().(syscall.WaitStatus); status.Signal() != syscall.SIGKILL {
					t.Errorf("%s, %s: the process ended with %v", severity, tc.how, cmd.ProcessState)
				}
			}
			if e := entry(); e == nil || e.Success != (tc.action != "") || !strings.Contains(e.Event.Description, tc.marked) ||
				tc.action != "" && e.Action != tc.action || tc.action == "" && !strings.Contains(e.FailureReason, "protected process") {
				t.Errorf("%s, %s: log entry %+v", severity, tc.how, e)
			}
		}
	}

	// The file is judged by who opens it too: by the name of the process and by its user.
	// Nothing writes to the FIFO, so the kill comes while the open waits.
	tool, other := filepath.Join(dir, "zz-guarded-tool"), uint32(65534)
	writeFile(t, tool, string(image), 0o755)
	if err := errors.Join(os.Chmod(filepath.Dir(dir), 0o755), os.Chmod(filepath.Join(dir, "watched", "fifo"), 0o644)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		program string
		as      *syscall.Credential
		who     EnforcementPolicy
	}{
		{tool, nil, EnforcementPolicy{MatchComm: "zz-guarded-tool", MatchCommMode: CommMatchExact}},
		{testBinary(t), &syscall.Credential{Uid: other, Gid: other}, EnforcementPolicy{MatchUID: &other}},
	} {
		p := tc.who
		p.ID, p.Name, p.Enabled, p.Action, p.KillAcknowledged = 7, "who", true, "kill", true
		p.EventTypes, p.MatchFilename, p.EnforcementCoverage = []string{"openat"}, filepath.Join(dir, "watched")+"/", "full"
		if err := tm.ReplacePolicies([]EnforcementPolicy{p}); err != nil {
			t.Fatal(err)
		}
		cmd := openedFileCommand(tc.program, dir, "fifo")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: tc.as}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		late := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
		_ = cmd.Wait()
		if status, _ := cmd.ProcessState.Sys().(syscall.WaitStatus); !late.Stop() || status.Signal() != syscall.SIGKILL {
			t.Errorf("%s: the process ended with %v after its time or by another signal", filepath.Base(tc.program), cmd.ProcessState)
		}
	}

	// After the last such policy a Kill policy does not wait for the file again.
	if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 7, Name: "link", Enabled: true, Action: "kill", KillAcknowledged: true,
		EventTypes: []string{"openat"}, MatchFilename: filepath.Join(dir, "link") + "/"}}); err != nil {
		t.Fatal(err)
	}
	cmd := openedFileCommand(testBinary(t), dir, "fifo")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	late := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
	_ = cmd.Wait()
	if !late.Stop() {
		t.Error("standard coverage: the process still waits in its open")
	}
}

// TestKernelProbesUnderLoad opens files and sends raw messages in more threads than the host
// has CPUs, on a kernel that lets them take the CPU from each other anywhere. Every open
// reaches its probe, and every message where that is a multi-kprobe (trace_raw_sendmsg_multi).
// The kernel runs no probe on a CPU where a thread waits inside an update of a BPF map: the
// status counts those runs, from the Linux version on that does.
func TestKernelProbesUnderLoad(t *testing.T) {
	tm, dir := openedFileLab(t, TraceManagerConfig{})
	if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 7, Name: "watched", Enabled: true, Action: "alert", EventTypes: []string{"openat"},
		MatchFilename: filepath.Join(dir, "watched") + "/", EnforcementCoverage: "full"}}); err != nil {
		t.Fatal(err)
	}
	const preemption = "/sys/kernel/debug/sched/preempt" // as "none voluntary (full)"
	modes, _ := os.ReadFile(preemption)
	_, mode, _ := strings.Cut(string(modes), "(")
	mode, _, preempts := strings.Cut(mode, ")")
	if preempts {
		if err := os.WriteFile(preemption, []byte("full"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.WriteFile(preemption, []byte(mode), 0) })
	}
	skippedUnderLoad := func(load string) uint64 {
		t.Helper()
		before := tm.Status().KernelRunsSkipped
		var helpers []*exec.Cmd
		for range 3 {
			helpers = append(helpers, openedFileCommand(testBinary(t), dir, load))
			if err := helpers[len(helpers)-1].Start(); err != nil {
				t.Fatal(err)
			}
		}
		for _, h := range helpers {
			if err := h.Wait(); err != nil {
				t.Fatal(err)
			}
		}
		return tm.Status().KernelRunsSkipped - before
	}
	// The agent updates maps too, so a few runs may be missing.
	if skipped := skippedUnderLoad("load"); skipped > 1000 {
		t.Errorf("the kernel skipped %d runs of the probes while threads opened files", skipped)
	}
	noMulti := features.HaveBPFLinkKprobeMulti()
	switch skipped := skippedUnderLoad("messages"); {
	case noMulti == nil && skipped > 1000:
		t.Errorf("the kernel skipped %d runs of the probes while threads sent raw messages", skipped)
	case noMulti != nil:
		t.Logf("%d runs skipped while threads sent raw messages: %v", skipped, noMulti)
	}
	other, err := cebpf.NewMap(&cebpf.MapSpec{Type: cebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	var updates sync.WaitGroup
	done := make(chan struct{})
	for range 4 {
		updates.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
					_ = other.Put(uint32(0), uint32(0))
				}
			}
		})
	}
	skipped := skippedUnderLoad("load")
	close(done)
	updates.Wait()
	_ = other.Close()
	version, err := features.LinuxVersionCode()
	if err != nil {
		t.Fatal(err)
	}
	if t.Logf("preemption %t, %d runs skipped beside map updates", preempts, skipped); preempts && version >= 6<<16|7<<8 && skipped == 0 {
		t.Error("the status counts no skipped run")
	}
}

// openedFileLab starts a trace manager and makes a directory with watched/f, watched/fifo,
// a link to watched and one to /etc/shadow.
func openedFileLab(t *testing.T, cfg TraceManagerConfig, beforeStart ...func(dir string)) (*TraceManager, string) {
	t.Helper()
	objects := os.Getenv("WAFIO_TEST_BPF_DIR")
	if objects == "" || os.Geteuid() != 0 || os.Getenv("WAFIO_EBPF_VM_SCENARIOS") != "1" {
		t.Skip("a test for the kernel lab")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	watched := filepath.Join(dir, "watched")
	if _, err := os.Stat("/etc/shadow"); err != nil {
		writeFile(t, "/etc/shadow", "root:*::0:::::\n", 0o600)
	}
	writeFile(t, filepath.Join(watched, "f"), "no program", 0o755)
	if err := errors.Join(unix.Mkfifo(filepath.Join(watched, "fifo"), 0o600), os.Symlink(watched, filepath.Join(dir, "link")),
		os.Symlink("/etc/shadow", filepath.Join(dir, "shadow"))); err != nil {
		t.Fatal(err)
	}
	cfg.ObjectPath = filepath.Join(objects, "wafio_trace.o")
	tm := NewTraceManager(cfg, log.New(io.Discard, "", 0))
	for _, run := range beforeStart {
		run(dir)
	}
	if err := tm.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tm.Stop() })
	return tm, dir
}

func openedFileCommand(program, dir, how string) *exec.Cmd {
	cmd := exec.Command(program, "-test.run=^TestOpenedFileHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), execHelperEnv+"="+how+" "+dir)
	return cmd
}

// openedFileHelper runs a process that opens the file in this way, waits until its events
// are read and returns its PID.
func openedFileHelper(t *testing.T, tm *TraceManager, dir, how string) uint32 {
	t.Helper()
	cmd := openedFileCommand(testBinary(t), dir, how)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v %s", how, err, out)
	}
	pid, end := uint32(cmd.Process.Pid), filepath.Join(dir, "end")
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if slices.ContainsFunc(tm.FilterRecentEvents("file", 0, 2000), func(e TraceEvent) bool { return e.PID == pid && e.Filename == end }) {
			return pid
		}
	}
	t.Fatalf("%s: the last open of the helper left no event", how)
	return 0
}

// TestOpenedFileHelper is the process of the tests above.
func TestOpenedFileHelper(t *testing.T) {
	how, dir, _ := strings.Cut(os.Getenv(execHelperEnv), " ")
	if dir == "" {
		t.Skip("runs as the child of the tests above")
	}
	runtime.LockOSThread()
	how, wait := strings.CutSuffix(how, ",wait")
	file, cwd := filepath.Join(dir, "link", "f"), unix.AT_FDCWD
	open := func(path string) error {
		fd, err := unix.Open(path, unix.O_RDONLY, 0)
		return errors.Join(err, unix.Close(fd))
	}
	path, err := unix.BytePtrFromString(file)
	if err != nil {
		t.Fatal(err)
	}
	switch over := filepath.Join(dir, "watched", "over", dir, "watched"); how {
	case "overlay":
		file = filepath.Join(over, "f")
	case "layers": // a directory: the overlay opens it in every layer
		file = filepath.Join(over, "sub")
	}
	switch how {
	case "link":
		err = open(file)
	case "fifo":
		err = open(filepath.Join(dir, "link", "fifo"))
	case "shadow":
		err = open(filepath.Join(dir, "shadow"))
	case "repeat": // until stdin ends, a file that is not there
		ended := make(chan struct{})
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(ended) }()
		for {
			_ = open(filepath.Join(dir, "missing"))
			select {
			case <-ended:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	case "relative":
		err = errors.Join(unix.Chdir(dir), open("link/f"))
	case "exec":
		if err = unix.Exec(file, []string{file}, nil); err == unix.ENOEXEC {
			err = nil
		}
	case "32-bit", "overlay", "layers":
		const at = 256 // the path, behind the code
		machineCode(t, func(page uint32) []byte {
			code := make([]byte, at, at+len(file)+1)
			copy(code, aroundInt80(int80(5, page+at)))
			return append(append(code, file...), 0)
		})()
	case "handle":
		handle, _, nameErr := unix.NameToHandleAt(cwd, file, 0)
		mount, mountErr := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err = errors.Join(nameErr, mountErr); err == nil {
			_, err = unix.OpenByHandleAt(mount, handle, unix.O_RDONLY)
		}
	case "long":
		if path, err = unix.BytePtrFromString(filepath.Join(dir, "watched", strings.Repeat("n", 255))); err == nil {
			err = uringCall(uringOpenat, false, cwd, unsafe.Pointer(path), 0)
		}
	case "uring", "worker":
		err = uringCall(uringOpenat, how == "worker", cwd, unsafe.Pointer(path), 0)
	case "wait", "register", "read", "exec-ring", "traced":
		err = uringOpenIn(how, uringRequest{op: uringOpenat, fd: cwd, addr: unsafe.Pointer(path)})
	case "tracer":
		err = traceUntilWork(dir)
	case "late":
		err = lateOpen(t, dir)
	case "deep":
		err = open(filepath.Join(dir, strings.Repeat("d/", 70), "f"))
	case "nameless": // the root directory of the lab stays in memory, an ext4 file does not
		stored := filepath.Join(imageTestDir(t), "f")
		writeFile(t, stored, "", 0o644)
		handle, _, nameErr := unix.NameToHandleAt(cwd, stored, 0)
		mount, mountErr := unix.Open(filepath.Dir(stored), unix.O_RDONLY|unix.O_DIRECTORY, 0)
		unix.Sync()
		if err = errors.Join(nameErr, mountErr, os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0)); err == nil {
			var fd int
			if fd, err = unix.OpenByHandleAt(mount, handle, unix.O_RDONLY); err == nil {
				err = open("/proc/self/fd/" + strconv.Itoa(fd))
			}
		}
	case "chroot":
		err = errors.Join(unix.Chroot(filepath.Dir(file)), open("/f"))
	case "pipe": // as a program opens /dev/stdin
		var ends [2]int
		if err = unix.Pipe(ends[:]); err == nil {
			err = open("/proc/self/fd/" + strconv.Itoa(ends[0]))
		}
	case "load", "messages":
		raw, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, unix.IPPROTO_ICMP)
		if err != nil {
			t.Fatal(err)
		}
		var threads sync.WaitGroup
		for range 4 {
			threads.Go(func() {
				runtime.LockOSThread()
				for end := time.Now().Add(2 * time.Second); time.Now().Before(end); {
					if how == "load" {
						_ = open(file)
					} else {
						_ = unix.Sendmsg(raw, make([]byte, 8), nil, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}, 0)
					}
				}
			})
		}
		threads.Wait()
	case "acct":
		err = unix.Acct(file)
		_, _, _ = unix.Syscall(unix.SYS_ACCT, 0, 0, 0) // off again
	case "fanotify", "scanner": // the open is one of another process
		err = fanotifyRead(filepath.Join(dir, "watched"), file, how == "scanner")
	case "directories":
		for lines := bufio.NewScanner(os.Stdin); err == nil && lines.Scan(); {
			err = errors.Join(unix.Chdir(lines.Text()), open("link/f"), open("own"))
			_ = open(filepath.Join(dir, "end"))
		}
	}
	if err != nil {
		t.Fatalf("%s: %v", how, err)
	}
	if wait {
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	_ = open(filepath.Join(dir, "end")) // not there: the event is what counts
}

// uringRequest is an entry of an io_uring submission queue.
type uringRequest struct {
	op, flags byte // the kernel's IORING_OP_* and IOSQE_*
	fd        int
	addr      unsafe.Pointer
	off       uint64
	size      uint32
	poll      uint32
}

const (
	uringFixed    = 1 << 0 // IOSQE_FIXED_FILE: uringSubmit registers fd
	uringLink     = 1 << 2 // IOSQE_IO_LINK: the next request starts when this one is done
	uringHardLink = 1 << 3 // IOSQE_IO_HARDLINK: also when this one fails, as a timeout does
	uringAsync    = 1 << 4 // IOSQE_ASYNC

	uringPollAdd, uringSendmsg, uringTimeout, uringAccept, uringConnect, uringOpenat = 6, 9, 11, 13, 16, 18
)

// uringCall runs an operation of io_uring on a descriptor, in this thread or in a worker
// of the kernel.
func uringCall(op byte, worker bool, fd int, addr unsafe.Pointer, off uint64) error {
	request := uringRequest{op: op, fd: fd, addr: addr, off: off}
	if worker {
		request.flags = uringAsync
	}
	_, wait, err := uringSubmit(request)
	if err != nil {
		return err
	}
	return wait()
}

// uringSubmit hands one or two requests to a new io_uring, in ring. wait returns their
// first error.
func uringSubmit(requests ...uringRequest) (ring uintptr, wait func() error, err error) {
	const getEvents, sqes = 1, 0x10000000
	n := uint32(len(requests))
	var params [120]byte
	ring, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, uintptr(n), uintptr(unsafe.Pointer(&params)), 0)
	if errno != 0 {
		return 0, nil, errno
	}
	le := binary.LittleEndian
	const sqTail, sqArray, cqCQEs = 44, 64, 100 // offsets in params
	array, cqes := le.Uint32(params[sqArray:]), le.Uint32(params[cqCQEs:])
	queue, err := unix.Mmap(int(ring), 0, int(max(array+4*n, cqes+2*16*n)), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return 0, nil, err
	}
	entries, err := unix.Mmap(int(ring), sqes, 64*int(n), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return 0, nil, err
	}
	for i, r := range requests {
		if r.flags&uringFixed != 0 {
			const registerFiles = 2
			file := int32(r.fd)
			if _, _, errno := unix.Syscall6(unix.SYS_IO_URING_REGISTER, ring, registerFiles, uintptr(unsafe.Pointer(&file)), 1, 0, 0); errno != 0 {
				return 0, nil, errno
			}
			r.fd = 0
		}
		entry := entries[64*i:]
		entry[0], entry[1] = r.op, r.flags
		le.PutUint32(entry[4:], uint32(r.fd))
		le.PutUint64(entry[8:], r.off)
		le.PutUint64(entry[16:], uint64(uintptr(r.addr)))
		le.PutUint32(entry[24:], r.size)
		le.PutUint32(entry[28:], r.poll)
		le.PutUint32(queue[array+4*uint32(i):], uint32(i))
	}
	le.PutUint32(queue[le.Uint32(params[sqTail:]):], n)
	enter := func(submit, results uint32) error {
		if _, _, errno := unix.Syscall6(unix.SYS_IO_URING_ENTER, ring, uintptr(submit), uintptr(results), getEvents, 0, 0); errno != 0 {
			return errno
		}
		return nil
	}
	if err := enter(n, 0); err != nil {
		return 0, nil, err
	}
	return ring, func() error {
		defer func() { _ = errors.Join(unix.Munmap(queue), unix.Munmap(entries), unix.Close(int(ring))) }()
		err := enter(0, n)
		for err == unix.EINTR { // a signal of the Go runtime ended the wait
			err = enter(0, n)
		}
		if err != nil {
			return err
		}
		for i := range n {
			if result := int32(le.Uint32(queue[cqes+16*i+8:])); result < 0 {
				return unix.Errno(-result)
			}
		}
		runtime.KeepAlive(requests)
		return nil
	}, nil
}

// fanotifyRead reads the event of an open of file by a shell, with io_uring if so. The
// kernel opens the file for the reader.
func fanotifyRead(dir, file string, uring bool) error {
	group, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC, unix.O_RDONLY)
	if err != nil {
		return err
	}
	if err := unix.FanotifyMark(group, unix.FAN_MARK_ADD, unix.FAN_OPEN|unix.FAN_EVENT_ON_CHILD, unix.AT_FDCWD, dir); err != nil {
		return err
	}
	_ = exec.Command("/bin/sh", "-c", ": < "+file).Run() // a Kill policy ends it
	event := make([]byte, 4096)
	if uring {
		const read = 22
		_, wait, err := uringSubmit(uringRequest{op: read, fd: group, addr: unsafe.Pointer(&event[0]), size: uint32(len(event))})
		if err != nil {
			return err
		}
		err = wait()
		runtime.KeepAlive(event)
		return err
	}
	_, err = unix.Read(group, event)
	return err
}

// uringOpenIn has io_uring open a file in this thread while the thread is in a system call,
// or at the end of it: the open waits for a timeout, or for a poll that ends there.
func uringOpenIn(how string, open uringRequest) error {
	event, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		return err
	}
	var ends [2]int
	if err := unix.Pipe(ends[:]); err != nil {
		return err
	}
	timeout := unix.Timespec{Nsec: 50e6}
	first := uringRequest{op: uringTimeout, flags: uringHardLink, fd: -1, addr: unsafe.Pointer(&timeout), size: 1}
	switch how {
	case "register":
		first = uringRequest{op: uringPollAdd, flags: uringFixed | uringLink, fd: event, poll: unix.POLLIN}
	case "exec-ring", "traced":
		first = uringRequest{op: uringPollAdd, flags: uringHardLink, fd: event, poll: unix.POLLIN}
	}
	ring, wait, err := uringSubmit(first, open)
	if err != nil {
		return err
	}
	after := func(d time.Duration, fd int) { time.AfterFunc(d, func() { _, _ = unix.Write(fd, eventOne[:]) }) }
	switch how {
	case "register": // waits until nothing uses the registered file
		const unregisterFiles = 3
		after(50*time.Millisecond, event)
		_, _, _ = unix.Syscall6(unix.SYS_IO_URING_REGISTER, ring, unregisterFiles, 0, 0, 0, 0)
	case "read":
		after(500*time.Millisecond, ends[1])
		_, _ = unix.Read(ends[0], make([]byte, 8))
	case "exec-ring": // ends the poll, and starts what is linked to it
		return unix.Exec("/bin/sh", []string{"sh", "-c", "read end; exit 0"}, nil)
	case "traced":
		if err := tracedGetppid(event); err != nil {
			return err
		}
	}
	if err := wait(); err != unix.ETIME {
		return err
	}
	return nil
}

// eventOne is what a writer adds to an eventfd.
var eventOne = [8]byte{1}

// tracedGetppid calls getppid under a tracer until that is done (traceUntilWork). A filter
// stops the call for the tracer a second time, before it runs.
func tracedGetppid(event int) error {
	tracer := openedFileCommand("/proc/self/exe", strconv.Itoa(unix.Gettid()), "tracer")
	tracer.ExtraFiles = []*os.File{os.NewFile(uintptr(event), "event")}
	start, err := tracer.StdinPipe()
	if err != nil {
		return err
	}
	if err := errors.Join(tracer.Start(), answerCall(unix.SYS_GETPPID, unix.SECCOMP_RET_TRACE), start.Close()); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- tracer.Wait() }()
	for {
		_, _, _ = unix.Syscall(unix.SYS_GETPPID, 0, 0, 0)
		select {
		case err := <-done:
			return err
		default:
		}
	}
}

// traceUntilWork stops the thread of tracedGetppid at the entry of the call, gives io_uring
// work for it, and lets it go on to the stop of the filter, on the way to which the kernel
// does that work.
func traceUntilWork(thread string) error {
	_, _ = io.Copy(io.Discard, os.Stdin) // the start
	tid, err := strconv.Atoi(thread)
	if err != nil {
		return err
	}
	if err := errors.Join(unix.PtraceSeize(tid), unix.PtraceInterrupt(tid)); err != nil {
		return err
	}
	const atCall = unix.SIGTRAP | 0x80 // PTRACE_O_TRACESYSGOOD
	for worked := false; ; {
		var status unix.WaitStatus
		if _, err := unix.Wait4(tid, &status, unix.WALL, nil); err != nil || !status.Stopped() {
			return err // killed
		}
		if worked {
			return unix.PtraceDetach(tid)
		}
		if err := unix.PtraceSetOptions(tid, unix.PTRACE_O_TRACESECCOMP|unix.PTRACE_O_TRACESYSGOOD); err != nil {
			return err
		}
		signal := status.StopSignal()
		if signal == atCall {
			var regs unix.PtraceRegs
			if err := unix.PtraceGetRegs(tid, &regs); err != nil {
				return err
			}
			if worked = regs.Orig_rax == unix.SYS_GETPPID && -int64(regs.Rax) == int64(unix.ENOSYS); worked {
				if _, err := unix.Write(3, eventOne[:]); err != nil {
					return err
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
		if signal == atCall || signal == unix.SIGTRAP {
			signal = 0
		}
		if err := unix.PtraceSyscall(tid, int(signal)); err != nil {
			return err
		}
	}
}

// answerCall has a seccomp filter of this thread answer a system call.
func answerCall(call, answer uint32) error {
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS}, // the number of the call
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: call},
		{Code: unix.BPF_RET | unix.BPF_K, K: answer},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&program))); errno != 0 {
		return errno
	}
	return nil
}

// lateOpen opens the FIFO by a path on a page the thread never touched and writes another
// path there while the open waits for a writer.
func lateOpen(t *testing.T, dir string) error {
	page := make([]byte, unix.Getpagesize())
	copy(page, filepath.Join(dir, "link", "fifo"))
	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		return err
	}
	if _, err := f.Write(page); err != nil {
		return err
	}
	path, err := unix.Mmap(int(f.Fd()), 0, len(page), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
	if err != nil {
		return err
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		copy(path, "/dev/null\x00")
		// The writer is a process of its own: its open is not one of this test.
		_ = exec.Command("/bin/sh", "-c", ": > "+filepath.Join(dir, "watched", "fifo")).Run()
	}()
	cwd := unix.AT_FDCWD
	_, _, errno := unix.Syscall6(unix.SYS_OPENAT, uintptr(cwd), uintptr(unsafe.Pointer(&path[0])), unix.O_RDONLY, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
