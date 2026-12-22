// Package golden keeps the JSON files under crates/<crate>/tests/golden equal to what the Go agent does. Other
// implementations of the agent read the same files.
package golden

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// Case is one entry of a golden file.
type Case struct {
	Name     string `json:"name"`
	Input    any    `json:"input"`
	Expected any    `json:"expected"`
	// Differs is set where the Rust agent gives something else on purpose.
	Differs *Difference `json:"differs,omitempty"`
}

// Difference is what the Rust agent gives instead of Expected.
type Difference struct {
	Reason   string `json:"reason"`
	Expected any    `json:"expected"`
}

// Check compares cases with crates/<crate>/tests/golden/<file>.json, or writes that file with -update. The calling
// package sits two directories below the repository root.
func Check(t *testing.T, crate, file string, cases []Case) {
	t.Helper()
	var got bytes.Buffer
	enc := json.NewEncoder(&got)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(cases); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "..", "crates", crate, "tests", "golden", file+".json")
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (write it with -update)", err)
	}
	if line := firstDifference(got.Bytes(), want); line > 0 {
		t.Errorf("%s:%d differs from what the code gives now; check the change, then rewrite it with -update", path, line)
	}
}

// firstDifference is the first line at which a and b differ, 0 when they are equal.
func firstDifference(a, b []byte) int {
	if bytes.Equal(a, b) {
		return 0
	}
	al, bl := bytes.Split(a, []byte("\n")), bytes.Split(b, []byte("\n"))
	for i := range min(len(al), len(bl)) {
		if !bytes.Equal(al[i], bl[i]) {
			return i + 1
		}
	}
	return min(len(al), len(bl)) + 1
}
