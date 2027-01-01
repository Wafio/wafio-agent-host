package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const envRunSubcommand = "WAFIO_TEST_SUBCOMMAND"

// A subcommand that needs no eBPF makes no bpf() call, also not while the
// program starts: an agent that watches the host would report it.
func TestSubcommandMakesNoBPFCall(t *testing.T) {
	if os.Getenv(envRunSubcommand) != "" {
		// An unknown profile ends fetch-data before it downloads anything.
		rootCmd.SetArgs([]string{"fetch-data", "--profile", "none"})
		if err := rootCmd.Execute(); err == nil {
			t.Fatal("fetch-data accepted an unknown profile")
		}
		return
	}
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace is not installed")
	}
	log := filepath.Join(t.TempDir(), "calls")
	cmd := exec.Command(strace, "-f", "-qq", "-e", "trace=execve,bpf", "-o", log, //nolint:gosec // G204: strace and this test binary
		os.Args[0], "-test.run=^TestSubcommandMakesNoBPFCall$")
	cmd.Env = append(os.Environ(), envRunSubcommand+"=1")
	out, runErr := cmd.CombinedOutput()
	calls, err := os.ReadFile(log)
	if err != nil || !strings.Contains(string(calls), "execve(") {
		t.Skipf("strace cannot trace here: %v %s", runErr, out)
	}
	if runErr != nil {
		t.Fatalf("the subcommand: %v\n%s", runErr, out)
	}
	for _, line := range strings.Split(string(calls), "\n") {
		if strings.Contains(line, "bpf(") {
			t.Errorf("bpf() call: %s", line)
		}
	}
}
