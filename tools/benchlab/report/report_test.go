package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
)

func TestParseFindsResultAmongKernelNoise(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "console.log")
	body := "LAB-BEGIN kernel=6.8\n" +
		"[    1.0] some kernel message\n" +
		"LAB-PHASE idle {\"secs\":1}\n" +
		"LAB-RESULT all {\"meta\":{\"kernel_release\":\"6.8\",\"vcpus\":1},\"startup\":{\"ready_ms\":12.5}}\r\n" +
		"LAB-END status=0\n"
	if err := os.WriteFile(log, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "r.json")
	if err := parse(log, out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `"ready_ms": 12.5`) {
		t.Fatalf("result file lacks the startup time:\n%s", got)
	}
}

func TestParseWithoutResultFails(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "console.log")
	if err := os.WriteFile(log, []byte("LAB-BEGIN kernel=6.8\nLAB-LOG open failed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := parse(log, filepath.Join(dir, "r.json")); err == nil {
		t.Fatal("a log without a result line parsed")
	}
}

func TestStealIsAShareOfAllVCPUs(t *testing.T) {
	r := lab.Resource{Secs: 10, StealMs: 400}
	if got := stealPct(r, 1); got != 4 {
		t.Fatalf("steal on 1 vCPU = %v, want 4", got)
	}
	if got := stealPct(r, 2); got != 2 {
		t.Fatalf("steal on 2 vCPUs = %v, want 2", got)
	}
}
