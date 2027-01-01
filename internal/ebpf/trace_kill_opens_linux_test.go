//go:build linux

package ebpf

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// With a Kill policy for one process name, an open by another is no kill candidate:
// a refused one is stored with its outcome. The named process is still killed while
// its open waits.
func TestKernelKillCandidateNeedsAMatch(t *testing.T) {
	tm, dir := openedFileLab(t, TraceManagerConfig{})
	const comm = "zz-guarded-tool" // 15 bytes, all a process name holds
	tool := filepath.Join(dir, comm)
	image, err := os.ReadFile(testBinary(t))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, tool, string(image), 0o755)
	if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 7, Name: "tool", Enabled: true, Action: "kill",
		EventTypes: []string{"openat"}, MatchComm: comm, MatchCommMode: CommMatchExact, MatchFilename: dir + "/"}}); err != nil {
		t.Fatal(err)
	}

	// The last open of the helper is of a file that is not there.
	pid, end := openedFileHelper(t, tm, dir, "link"), filepath.Join(dir, "end")
	events := tm.FilterRecentEvents("file", 0, 2000)
	i := slices.IndexFunc(events, func(e TraceEvent) bool { return e.PID == pid && e.Filename == end })
	if i < 0 || events[i].ActivityOutcome != "failure" || events[i].RetVal != -int64(unix.ENOENT) {
		t.Errorf("open by another process: %+v", events[max(i, 0)])
	}

	// Nothing writes to the FIFO: only the kill ends this open.
	cmd := openedFileCommand(tool, dir, "fifo")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	late := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
	_ = cmd.Wait()
	if status, _ := cmd.ProcessState.Sys().(syscall.WaitStatus); !late.Stop() || status.Signal() != syscall.SIGKILL {
		t.Errorf("the named process ended with %v after its time or by another signal", cmd.ProcessState)
	}
}
