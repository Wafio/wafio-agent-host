//go:build unix

package agent

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/agentcore"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc/peer"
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

// A DNS answer adds addresses but never removes the one the control plane
// proved itself on, and only that one is saved.
func TestProvenControlPlaneSurvivesAnotherDNSAnswer(t *testing.T) {
	t.Setenv(envFirewallStateFile, filepath.Join(t.TempDir(), "s.json"))
	reset := func() {
		pinnedCPEndpoints.Store(nil)
		provenCPEndpoint.Store(nil)
		answeredCPEndpoints.Store(nil)
	}
	reset()
	t.Cleanup(reset)
	resolve := func(ips ...string) []netip.AddrPort {
		var answer agentcore.LookupNetIPFunc = func(context.Context, string, string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, ip := range ips {
				out = append(out, netip.MustParseAddr(ip))
			}
			return out, nil
		}
		return refreshPinnedEndpoints(context.Background(), "cp.example.com:9090", &fakeCPSetter{}, answer)
	}
	peer := func(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 9090} }
	ap := func(ip string) netip.AddrPort { return netip.MustParseAddrPort(ip + ":9090") }
	saved := func() []netip.AddrPort {
		rec, _, err := loadLastGoodFirewall()
		if err != nil || rec == nil {
			t.Fatalf("record: %v", err)
		}
		return rec.endpoints()
	}

	resolve("203.0.113.9")
	markControlPlaneProven(peer("203.0.113.9"))
	saveLastGoodFirewall([]byte(`{}`), 1)

	if got := resolve("198.51.100.66"); !slices.Equal(got, []netip.AddrPort{ap("198.51.100.66"), ap("203.0.113.9")}) {
		t.Fatalf("pinned %v", got)
	}
	markControlPlaneProven(peer("192.0.2.1")) // not an endpoint the stream dials
	if got := saved(); !slices.Equal(got, []netip.AddrPort{ap("203.0.113.9")}) {
		t.Fatalf("saved %v, want the proven address only", got)
	}

	// The control plane moved and answered on the new address.
	markControlPlaneProven(peer("198.51.100.66"))
	if got := saved(); !slices.Equal(got, []netip.AddrPort{ap("198.51.100.66")}) {
		t.Fatalf("saved %v", got)
	}
	if got := resolve("198.51.100.66"); !slices.Equal(got, []netip.AddrPort{ap("198.51.100.66")}) {
		t.Fatalf("the old address stays pinned: %v", got)
	}

	// Two addresses of one control plane are both kept for a start without DNS.
	resolve("192.0.2.20", "198.51.100.66")
	if got := saved(); len(got) != 2 || got[0] != ap("198.51.100.66") {
		t.Fatalf("saved %v, want the proven address first and the other of its answer", got)
	}
}

// The proven address is dialed first while the last answer names it or there
// is none; attempts without a welcome move on.
func TestDialOrder(t *testing.T) {
	a, b, c := netip.MustParseAddrPort("192.0.2.1:9090"), netip.MustParseAddrPort("192.0.2.2:9090"), netip.MustParseAddrPort("192.0.2.3:9090")
	reset := func() {
		pinnedCPEndpoints.Store(nil)
		provenCPEndpoint.Store(nil)
		answeredCPEndpoints.Store(nil)
	}
	reset()
	t.Cleanup(reset)
	pinned := []netip.AddrPort{a, b, c}
	provenCPEndpoint.Store(&c)
	for attempt, want := range [][]netip.AddrPort{{c, a, b}, {a, b, c}, {b, c, a}, {c, a, b}} {
		if got := dialOrder(pinned, attempt); !slices.Equal(got, want) {
			t.Errorf("attempt %d: %v, want %v", attempt, got, want)
		}
	}
	if !slices.Equal(pinned, []netip.AddrPort{a, b, c}) {
		t.Errorf("pinned set reordered: %v", pinned)
	}
	// The answer no longer names the proven address: the answer's order first.
	answeredCPEndpoints.Store(&[]netip.AddrPort{a, b})
	for attempt, want := range [][]netip.AddrPort{{a, b, c}, {b, c, a}, {c, a, b}} {
		if got := dialOrder(pinned, attempt); !slices.Equal(got, want) {
			t.Errorf("proven outside the answer, attempt %d: %v, want %v", attempt, got, want)
		}
	}
	answeredCPEndpoints.Store(&[]netip.AddrPort{a, c})
	if got := dialOrder(pinned, 0); got[0] != c {
		t.Errorf("proven inside the answer: %v", got)
	}

	// At start the configured address is another literal one than the saved
	// record proved: it is dialed first, without a DNS answer.
	reset()
	t.Setenv(envFirewallStateFile, filepath.Join(t.TempDir(), "s.json"))
	provenCPEndpoint.Store(&a)
	noDNS := func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("a literal address was looked up")
		return nil, nil
	}
	moved := refreshPinnedEndpoints(context.Background(), b.String(), &fakeCPSetter{}, noDNS)
	for attempt, want := range []netip.AddrPort{b, a, b} {
		if got := dialOrder(moved, attempt); got[0] != want {
			t.Errorf("changed literal address, attempt %d: %v, want %v first", attempt, got, want)
		}
	}

	provenCPEndpoint.Store(nil)
	if got := dialOrder(pinned, 0); !slices.Equal(got, pinned) {
		t.Errorf("nothing proven: %v", got)
	}
}

type welcomeStream struct {
	agentv1.AgentControl_StreamClient
	ctx  context.Context
	msgs []*agentv1.ServerMessage
}

func (s *welcomeStream) Context() context.Context { return s.ctx }

func (s *welcomeStream) Recv() (*agentv1.ServerMessage, error) {
	if len(s.msgs) == 0 {
		return nil, io.EOF
	}
	m := s.msgs[0]
	s.msgs = s.msgs[1:]
	return m, nil
}

// A welcome on the stream proves the address it came from.
func TestWelcomeProvesTheControlPlaneAddress(t *testing.T) {
	recordFiles(t)
	ap := netip.MustParseAddrPort("203.0.113.9:9090")
	pinnedCPEndpoints.Store(&[]netip.AddrPort{ap})
	provenCPEndpoint.Store(nil)
	dialAttempts.Store(3)
	t.Cleanup(func() {
		pinnedCPEndpoints.Store(nil)
		provenCPEndpoint.Store(nil)
		dialAttempts.Store(0)
	})
	stream := &welcomeStream{
		ctx:  peer.NewContext(context.Background(), &peer.Peer{Addr: net.TCPAddrFromAddrPort(ap)}),
		msgs: []*agentv1.ServerMessage{{Kind: &agentv1.ServerMessage_Welcome{Welcome: &agentv1.Welcome{}}}},
	}
	send := func(*agentv1.AgentMessage) error { return nil }
	if err := receiveEBPFStream(stream, newTelemetryDemand(), newTraceForwardFilter(), send); err != nil {
		t.Fatal(err)
	}
	if p := provenCPEndpoint.Load(); p == nil || *p != ap || dialAttempts.Load() != 0 {
		t.Fatalf("proven %v, attempts %d", p, dialAttempts.Load())
	}
}
