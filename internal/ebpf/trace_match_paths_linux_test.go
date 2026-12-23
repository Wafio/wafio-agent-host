package ebpf

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRelativeExecPathResolvedWhenCertain(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	sleep, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Skip("no /bin/sleep")
	}
	for path, content := range map[string][]byte{
		filepath.Join(dir, "payload"):   sleep,
		filepath.Join(other, "payload"): []byte("another file"),
		filepath.Join(dir, "x.sh"):      []byte("#!/bin/sh\nread _\n"),
	} {
		if err := os.WriteFile(path, content, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	start := func(name string, args ...string) *exec.Cmd {
		t.Helper()
		cmd := exec.Command("./"+name, args...)
		cmd.Dir = dir
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
		// Start returns before the kernel has set up the new arguments.
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			line, _ := os.ReadFile("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/cmdline")
			if strings.Contains(string(line), name) || time.Now().After(deadline) {
				return cmd
			}
		}
	}
	event := func(pid int, name string) TraceEvent {
		return rawEvent(uint32(pid), TraceExecve, "./"+name, "").ToTraceEvent(0)
	}
	binary, script := start("payload", "60"), start("x.sh")
	for name, pid := range map[string]int{"payload": binary.Process.Pid, "x.sh": script.Process.Pid} {
		te := event(pid, name)
		if te.Filename != filepath.Join(dir, name) || te.PathUnresolved {
			t.Errorf("%s: filename=%q unresolved=%t, want the full path", name, te.Filename, te.PathUnresolved)
		}
		kill := EnforcementPolicy{Name: "p", Action: "kill", EventTypes: []string{"execve"}, MatchFilename: dir + "/"}
		if action, note := evalOne(t, kill, te); action != ActionKill || note != "" {
			t.Errorf("%s under a watched directory: action=%d note=%q", name, action, note)
		}
		kill.MatchFilename = "./" + name
		if action, _ := evalOne(t, kill, te); action != ActionKill {
			t.Errorf("%s: a term on the relative spelling no longer matches: action=%d", name, action)
		}
	}

	prev := procCWDFn
	procCWDFn = func(uint32) (string, error) { return other, nil }
	t.Cleanup(func() { procCWDFn = prev })
	gone := exec.Command("/bin/sleep", "0")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	for why, pid := range map[string]int{"another file at the path": binary.Process.Pid, "the process is gone": gone.Process.Pid} {
		if te := event(pid, "payload"); te.Filename != "./payload" || !te.PathUnresolved {
			t.Errorf("%s: filename=%q unresolved=%t, want the path as written", why, te.Filename, te.PathUnresolved)
		}
	}
}
