//go:build unix

package agent

import (
	"encoding/json"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// recordFiles points the record locations at temporary directories.
func recordFiles(t *testing.T) (lib, run, shared string) {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"lib", "run", "shared"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	lib, run = filepath.Join(dir, "lib", "s.json"), filepath.Join(dir, "run", "s.json")
	shared = filepath.Join(dir, "shared", "s.json")
	oldOwn, oldShared := defaultFirewallStateFiles, sharedFirewallStateFile
	t.Cleanup(func() { defaultFirewallStateFiles, sharedFirewallStateFile = oldOwn, oldShared })
	defaultFirewallStateFiles, sharedFirewallStateFile = []string{lib, run}, shared
	t.Setenv(envFirewallStateFile, "")
	return lib, run, shared
}

func writeRecord(t *testing.T, path string, gen int64, state string) {
	t.Helper()
	b, err := json.Marshal(savedFirewall{Version: 1, Generation: gen, SavedAt: time.Now().UTC(), State: json.RawMessage(state)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// loadedFrom returns the path of the record the agent would restore.
func loadedFrom(t *testing.T) string {
	t.Helper()
	rec, path, _ := loadLastGoodFirewall()
	if rec == nil {
		return ""
	}
	return path
}

// The shared directory is read only on a unit that gives the agent neither of
// its own directories.
func TestSharedRecordOnlyWithoutOwnDirectories(t *testing.T) {
	lib, run, shared := recordFiles(t)
	writeRecord(t, shared, 99, `{}`)
	if got := loadedFrom(t); got != "" {
		t.Fatalf("own directories exist: loaded %q", got)
	}
	writeRecord(t, lib, 1, `{}`)
	if err := os.Chmod(lib, 0o644); err != nil {
		t.Fatal(err)
	}
	if rec, path, err := loadLastGoodFirewall(); rec != nil || err == nil {
		t.Fatalf("own record refused: %+v %q %v, want no record and a reason", rec, path, err)
	}
	for _, dir := range []string{filepath.Dir(lib), filepath.Dir(run)} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	if got := loadedFrom(t); got != shared {
		t.Fatalf("no own directory: loaded %q", got)
	}
}

// A refusal is reported also when another location has a usable record.
func TestRefusedRecordIsReportedBesideAUsableOne(t *testing.T) {
	lib, run, _ := recordFiles(t)
	writeRecord(t, lib, 9, `{}`)
	writeRecord(t, run, 1, `{}`)
	if err := os.Chmod(lib, 0o644); err != nil {
		t.Fatal(err)
	}
	if rec, path, err := loadLastGoodFirewall(); rec == nil || path != run || err == nil {
		t.Fatalf("%+v %q %v", rec, path, err)
	}
}

func TestRecordOfAnotherUserIsRefused(t *testing.T) {
	lib, _, _ := recordFiles(t)
	writeRecord(t, lib, 1, `{}`)
	old := ownerUID
	t.Cleanup(func() { ownerUID = old })
	for name, dirs := range map[string]bool{"file": false, "directory": true} {
		ownerUID = func(fi fs.FileInfo) int {
			if fi.IsDir() == dirs {
				return os.Geteuid() + 1
			}
			return old(fi)
		}
		if rec, _, err := loadLastGoodFirewall(); rec != nil || err == nil {
			t.Errorf("%s of another user: %+v %v", name, rec, err)
		}
	}
}

// A first location that cannot be written is logged when it starts failing,
// not on every save.
func TestFailedSaveIsLoggedOnce(t *testing.T) {
	lib, run, _ := recordFiles(t)
	saveFailing.Store(false)
	var logs lockedBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	save := func(libWritable bool) {
		_ = os.RemoveAll(filepath.Dir(lib))
		if libWritable {
			if err := os.Mkdir(filepath.Dir(lib), 0o700); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(filepath.Dir(lib), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		saveLastGoodFirewall([]byte(`{}`), 1)
	}
	save(false)
	save(false)
	if n := strings.Count(logs.String(), "saved to "+run+" only"); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, logs.String())
	}
	save(true)
	save(false)
	if n := strings.Count(logs.String(), "saved to "); n != 2 {
		t.Fatalf("a new failure after a good save: %d lines", n)
	}
}

func TestNullStateRecordDoesNotWin(t *testing.T) {
	lib, run, _ := recordFiles(t)
	writeRecord(t, lib, 9, `null`)
	writeRecord(t, run, 1, `{}`)
	if got := loadedFrom(t); got != run {
		t.Fatalf("loaded %q, want the record with a state", got)
	}
}

func TestRecordNotPrivateToTheAgentIsSkipped(t *testing.T) {
	lib, run, _ := recordFiles(t)
	cases := map[string]func(){
		"readable by others": func() {
			writeRecord(t, lib, 1, `{}`)
			if err := os.Chmod(lib, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"link": func() {
			writeRecord(t, run, 1, `{}`)
			if err := os.Symlink(run, lib); err != nil {
				t.Fatal(err)
			}
		},
		"fifo": func() {
			if err := syscall.Mkfifo(lib, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"directory another group writes to": func() {
			groups, _ := os.Getgroups()
			i := slices.IndexFunc(groups, func(g int) bool { return g != os.Getegid() })
			if i < 0 {
				return
			}
			writeRecord(t, lib, 1, `{}`)
			if err := os.Chown(filepath.Dir(lib), -1, groups[i]); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Dir(lib), 0o770); err != nil { //nolint:gosec // G302: the case under test
				t.Fatal(err)
			}
		},
		"directory others write to": func() {
			writeRecord(t, lib, 1, `{}`)
			if err := os.Chmod(filepath.Dir(lib), 0o777); err != nil { //nolint:gosec // G302: the case under test
				t.Fatal(err)
			}
		},
	}
	for name, setUp := range cases {
		setUp()
		defaultFirewallStateFiles = []string{lib}
		if _, err := os.Lstat(lib); err != nil {
			continue // no second group to hand the directory to
		}
		if rec, _, err := loadLastGoodFirewall(); rec != nil || err == nil {
			t.Errorf("%s: %+v %v, want refused with a reason", name, rec, err)
		}
		_ = os.Remove(lib)
		_ = os.Remove(run)
		if err := os.Chown(filepath.Dir(lib), -1, os.Getegid()); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Dir(lib), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}
