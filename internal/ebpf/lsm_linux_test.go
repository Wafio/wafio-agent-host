//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
	"golang.org/x/sys/unix"
)

// newLSMProtectedMap stands in for the trace object's protected set.
func newLSMProtectedMap(t *testing.T) *cebpf.Map {
	t.Helper()
	m, err := cebpf.NewMap(&cebpf.MapSpec{Type: cebpf.Hash, KeySize: 4, ValueSize: 8, MaxEntries: maxProtectedTGIDs})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

// newLSMTraceConfig stands in for the trace object's config, set to cfg.
func newLSMTraceConfig(t *testing.T, cfg TraceConfigBPF) *cebpf.Map {
	t.Helper()
	m, err := cebpf.NewMap(&cebpf.MapSpec{Type: cebpf.Array, KeySize: 4, ValueSize: 32, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.Update(uint32(0), cfg, cebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	return m
}

var lsmTraceAll = TraceConfigBPF{Enabled: 1, EventMaskLo: ^uint32(0)}

// The LSM object loads on the running kernel. From 5.11 every program must
// load; before, the exec and open programs may be dropped (bpf_d_path).
func TestBPFLSMObjectLoads(t *testing.T) {
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" {
		t.Skip("set WAFIO_TEST_BPF_DIR to the compiled objects (needs root)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	spec, err := cebpf.LoadCollectionSpec(filepath.Join(dir, lsmObjectName))
	if err != nil {
		t.Fatal(err)
	}
	opts := cebpf.CollectionOptions{Programs: cebpf.ProgramOptions{LogLevel: cebpf.LogLevelStats}, MapReplacements: map[string]*cebpf.Map{
		traceMapProtected: newLSMProtectedMap(t), traceMapConfig: newLSMTraceConfig(t, lsmTraceAll)}}
	coll, dropped, err := createDroppingOptional(spec.Programs, lsmPrograms,
		func() (*cebpf.Collection, error) { return cebpf.NewCollectionWithOptions(spec, opts) })
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()
	var u unix.Utsname
	_ = unix.Uname(&u)
	release := unix.ByteSliceToString(u.Release[:])
	for name, why := range dropped {
		t.Logf("%s dropped on %s: %v", name, release, why)
	}
	// path_chown takes kuid_t and kgid_t by value: trampolines take struct
	// arguments from 6.1.
	if !kernelAtLeast(release, 6, 1) {
		delete(dropped, "wafio_lsm_chown")
	}
	if kernelAtLeast(release, 5, 11) && len(dropped) > 0 {
		t.Fatalf("%d programs dropped on %s", len(dropped), release)
	}
	if len(coll.Programs) == 0 {
		t.Fatal("no program loaded")
	}
	for _, name := range lsmPrograms {
		if p := coll.Programs[name]; p != nil {
			n := processedInsns(t, p.VerifierLog)
			t.Logf("%s: %d instructions processed", name, n)
			if n > verifierInsnBudget {
				t.Errorf("%s: %d processed instructions, keep it under %d", name, n, verifierInsnBudget)
			}
		}
	}
}

// processedInsns reads what the verifier counted from its log (every kernel writes it).
func processedInsns(t *testing.T, verifierLog string) int {
	t.Helper()
	// The total comes last: 7.0 first lists "insns processed a+b", one count a function.
	_, rest, _ := strings.Cut(verifierLog[max(strings.LastIndex(verifierLog, "processed "), 0):], "processed ")
	var n int
	if _, err := fmt.Sscan(rest, &n); err != nil {
		t.Fatalf("no count in the verifier log %q", verifierLog)
	}
	return n
}

func TestProcessedInsnsIsTheTotal(t *testing.T) {
	const log = "stack depth 72+16\ninsns processed 2617+65002\nprocessed 164035 insns (limit 1000000)\n"
	if n := processedInsns(t, log); n != 164035 {
		t.Errorf("counted %d instructions, want 164035", n)
	}
}

func kernelAtLeast(release string, major, minor int) bool {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return false
	}
	ma, _ := strconv.Atoi(parts[0])
	mi, _ := strconv.Atoi(strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	return ma > major || (ma == major && mi >= minor)
}

const lsmHelperEnv = "WAFIO_TEST_LSM_HELPER"

// A Kill policy denies the operation it names, for another process, and only
// that one: open under a path prefix, connect to an address and port, exec
// by basename, bpf() by process name. A protected process and an empty policy
// set are never denied. Needs root, the objects and bpf in the kernel's LSM
// list.
func TestKernelLSMDenies(t *testing.T) {
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" || os.Geteuid() != 0 {
		t.Skip("needs root and WAFIO_TEST_BPF_DIR")
	}
	data, err := os.ReadFile(kernelLSMListPath)
	if err != nil || !slices.Contains(parseKernelLSMList(string(data)), "bpf") {
		t.Skipf("bpf is not in the kernel's LSM list (%q, %v): boot with lsm=...,bpf", data, err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	protected := newLSMProtectedMap(t)
	traceConfig := newLSMTraceConfig(t, lsmTraceAll)
	l, err := loadLSM(filepath.Join(dir, lsmObjectName), protected, traceConfig, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	tm := quietManager(l)
	t.Cleanup(tm.stopLSM)
	// 5.10 refuses bpf_d_path in exec and open: those ops are not denied there.
	t.Logf("attached: %v", l.attached)
	hooked := func(op string) bool {
		kind, _, _ := strings.Cut(op, " ")
		return slices.Contains(l.attached, "wafio_lsm_"+kind)
	}

	tmp := t.TempDir()
	denyDir, allowDir, fullDir := filepath.Join(tmp, "deny"), filepath.Join(tmp, "allow"), filepath.Join(tmp, "full")
	deny, allow := filepath.Join(denyDir, "secret"), filepath.Join(allowDir, "ok")
	for _, d := range []string{denyDir, allowDir, fullDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"secret", "ok", "gone", "moved", "mode", "owner", "cut"} {
			if err := os.WriteFile(filepath.Join(d, name), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	trueBin, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true binary")
	}
	body, err := os.ReadFile(trueBin)
	if err != nil {
		t.Fatal(err)
	}
	denyExe, allowExe := filepath.Join(tmp, "lsm-deny-exe"), filepath.Join(tmp, "lsm-allow-exe")
	for _, f := range []string{denyExe, allowExe} {
		if err := os.WriteFile(f, body, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var ports []string
	for _, addr := range []string{"127.0.0.1:0", "127.0.0.1:0", "[::1]:0", "[::1]:0"} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		ports = append(ports, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	}
	for range 2 {
		ln, err := net.ListenUDP("udp", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		ports = append(ports, strconv.Itoa(ln.LocalAddr().(*net.UDPAddr).Port))
	}

	policies := compileLSMTables(map[uint32]*EnforcementPolicy{
		1: lsmKill(1, EnforcementPolicy{EventTypes: []string{"openat"}, MatchFilename: filepath.Join(tmp, "deny") + "/"}),
		2: lsmKill(2, EnforcementPolicy{EventTypes: []string{"connect"}, MatchDestIP: "127.0.0.1", MatchDestPort: ports[0]}),
		3: lsmKill(3, EnforcementPolicy{EventTypes: []string{"execve"}, MatchComm: "lsm-deny-exe", MatchCommMode: CommMatchExact}),
		4: lsmKill(4, EnforcementPolicy{EventTypes: []string{"bpf"}, MatchComm: "lsm-bpf-deny"}),
		5: lsmKill(5, EnforcementPolicy{EventTypes: []string{"unlink", "rename", "chmod", "chown"}, MatchFilename: denyDir + "/"}),
		6: lsmKill(6, EnforcementPolicy{EventTypes: []string{"socket"}, MatchComm: "lsm-sock-deny"}),
		7: lsmKill(7, EnforcementPolicy{EventTypes: []string{"connect"}, MatchDestPort: ports[2]}),
		8: lsmKill(8, EnforcementPolicy{EventTypes: []string{"sendto"}, MatchDestPort: ports[4]}),
		9: lsmKill(9, EnforcementPolicy{EventTypes: []string{"rename"}, MatchFilename: fullDir + "/", EnforcementCoverage: "full"}),
	})
	tm.writeLSM(policies)
	wantActive := 0
	for _, names := range [][]string{{"wafio_lsm_open", "wafio_lsm_create", "wafio_lsm_truncate"}, {"wafio_lsm_connect"}, {"wafio_lsm_connect"}, {"wafio_lsm_send"}, {"wafio_lsm_exec"}, {"wafio_lsm_bpf"},
		{"wafio_lsm_unlink", "wafio_lsm_rename", "wafio_lsm_chmod", "wafio_lsm_chown"}, {"wafio_lsm_socket"},
		{"wafio_lsm_rename", "wafio_lsm_link", "wafio_lsm_symlink"}} {
		if slices.ContainsFunc(names, func(n string) bool { return slices.Contains(l.attached, n) }) {
			wantActive++
		}
	}
	if p, _, _, _ := tm.lsmStatus(); len(p) != wantActive {
		t.Fatalf("policies %v deny, want %d (attached %v)", p, wantActive, l.attached)
	}
	ops := []string{
		"open " + deny, "open " + allow,
		"connect 127.0.0.1:" + ports[0], "connect 127.0.0.1:" + ports[1],
		"connect [::1]:" + ports[2], "connect [::1]:" + ports[3],
		"send 127.0.0.1:" + ports[4], "send 127.0.0.1:" + ports[5],
		"send [::1]:" + ports[4], "send [::1]:" + ports[5],
		"exec " + denyExe, "exec " + allowExe,
		"bpf lsm-bpf-deny", "bpf lsm-bpf-allow",
		"create " + filepath.Join(denyDir, "new"), "create " + filepath.Join(allowDir, "new"),
		"truncate " + filepath.Join(denyDir, "cut"), "truncate " + filepath.Join(allowDir, "cut"),
		"unlink " + filepath.Join(denyDir, "gone"), "unlink " + filepath.Join(allowDir, "gone"),
		// The old name or the new one: moving a file over a named path is denied too.
		"rename " + filepath.Join(denyDir, "moved") + " " + filepath.Join(allowDir, "from-deny"),
		"rename " + filepath.Join(allowDir, "moved") + " " + filepath.Join(allowDir, "moved2"),
		"rename " + filepath.Join(allowDir, "ok") + " " + filepath.Join(denyDir, "into"),
		"rename " + filepath.Join(allowDir, "moved2") + " " + filepath.Join(allowDir, "moved3"),
		// A link, for a policy with full coverage only: the file and the new name of
		// link(), the new name of symlink().
		"link " + filepath.Join(fullDir, "ok") + " " + filepath.Join(allowDir, "link1"),
		"link " + filepath.Join(denyDir, "ok") + " " + filepath.Join(allowDir, "link2"),
		"link " + filepath.Join(allowDir, "mode") + " " + filepath.Join(fullDir, "link"),
		"link " + filepath.Join(allowDir, "mode") + " " + filepath.Join(denyDir, "link"),
		"symlink /x " + filepath.Join(fullDir, "symlink"),
		"symlink " + filepath.Join(fullDir, "ok") + " " + filepath.Join(denyDir, "symlink"),
		"chmod " + filepath.Join(denyDir, "mode"), "chmod " + filepath.Join(allowDir, "mode"),
		"chown " + filepath.Join(denyDir, "owner"), "chown " + filepath.Join(allowDir, "owner"),
		"socket lsm-sock-deny", "socket lsm-sock-allow",
	}
	check := func(name string, got []string, denied func(i int) bool) {
		t.Helper()
		for i, op := range ops {
			if want := denied(i); (got[i] == "EPERM") != want {
				t.Errorf("%s: %s = %s, denied want %t", name, op, got[i], want)
			}
		}
	}
	want := 0
	for i, op := range ops {
		if i%2 == 0 && hooked(op) {
			want++
		}
	}
	check("policies", runLSMHelper(t, ops, nil), func(i int) bool { return i%2 == 0 && hooked(ops[i]) })
	if hooked("create") {
		if _, err := os.Stat(filepath.Join(denyDir, "new")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a denied O_CREAT open left the file behind (%v)", err)
		}
	}
	if _, n, _, _ := tm.lsmStatus(); n != uint64(want) {
		t.Errorf("lsm_denied = %d, want %d", n, want)
	}
	t.Run("long paths", func(t *testing.T) { testLSMLongPaths(t, tm, l, body, denyDir, allowDir, fullDir) })
	tm.writeLSM(policies)
	t.Run("fanotify reader", func(t *testing.T) {
		if !hooked("open") {
			t.Skip("open is not denied on this kernel")
		}
		if fd, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC, unix.O_RDONLY); errors.Is(err, unix.ENOSYS) {
			t.Skip("this kernel has no fanotify (CONFIG_FANOTIFY)")
		} else if err == nil {
			_ = unix.Close(fd)
		}
		// This process is the agent: its own calls are never refused.
		agent := func(path string) func() string {
			return func() string {
				f, err := os.Open(path)
				if errors.Is(err, syscall.EPERM) {
					return "EPERM"
				} else if err != nil {
					return err.Error()
				}
				_ = f.Close()
				return "ok"
			}
		}
		testLSMFanotifyReader(t, "r", deny, "ok", agent(deny))
		testLSMFanotifyReader(t, "rw", deny, "EPERM", agent(deny))

		// A layer of an overlay, as a container has one. The kernel opens the file
		// in that layer below the overlay file. From 6.5, and on some distribution
		// kernels before, it names it by its path in the layer: the policy for
		// that path then refuses the read through the overlay. A reader that
		// watches the file changes nothing about it.
		layer, merged := t.TempDir(), t.TempDir()
		if err := errors.Join(os.MkdirAll(layer+denyDir, 0o755), os.WriteFile(layer+deny, []byte("x"), 0o644),
			unix.Mount("overlay", merged, "overlay", unix.MS_RDONLY, "lowerdir="+layer+":"+allowDir)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Unmount(merged, unix.MNT_DETACH) })
		file := merged + deny
		other := func() string { return runLSMHelper(t, []string{"open " + file}, nil)[0] }
		want := other()
		var u unix.Utsname
		_ = unix.Uname(&u)
		if kernelAtLeast(unix.ByteSliceToString(u.Release[:]), 6, 5) && want != "EPERM" {
			t.Errorf("read through an overlay: %s, want EPERM", want)
		}
		testLSMFanotifyReader(t, "r", file, want, other)
		testLSMFanotifyReader(t, "r", file, want, agent(file))
	})
	// Every hook gave its scratch back, on every CPU.
	for key := range uint32(4) {
		perCPU, err := lsmScratchBusy(l, key)
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(perCPU, func(n uint64) bool { return n != 0 }) {
			t.Errorf("scratch %d still claimed: %v", key, perCPU)
		}
	}
	// An event the trace configuration drops is never killed: not denied either.
	for name, cfg := range map[string]TraceConfigBPF{
		"tracing off":     {EventMaskLo: ^uint32(0)},
		"severity above":  {Enabled: 1, EventMaskLo: ^uint32(0), MinSeverity: SevMedium},
		"no event chosen": {Enabled: 1},
	} {
		if err := traceConfig.Update(uint32(0), cfg, cebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		check(name, runLSMHelper(t, ops, nil), func(int) bool { return false })
	}
	if err := traceConfig.Update(uint32(0), lsmTraceAll, cebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	// The exec runs in a forked child, which is not protected (the trace
	// object, not loaded here, would have it inherit the entry).
	protect := func(pid uint32, ticks uint64) {
		if err := protected.Update(pid, ticks, cebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = protected.Delete(pid) })
	}
	check("protected", runLSMHelper(t, ops, protect), func(i int) bool { return ops[i] == "exec "+denyExe && hooked(ops[i]) })
	tm.writeLSM(compileLSMTables(nil))
	check("no policies", runLSMHelper(t, ops, nil), func(int) bool { return false })
}

// The kernel opens the file of a fanotify event for its reader, which is no call
// of the reader: a file it only reads is not refused, so the open that waits for
// the reader's permission answer goes on. want is what both the reader of path and
// open, which opens path, get.
func testLSMFanotifyReader(t *testing.T, mode, path, want string, open func() string) {
	t.Helper()
	cmd := exec.Command(testBinary(t), "-test.run=^TestLSMHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), lsmHelperEnv+"=permit "+mode+" "+path)
	cmd.Stdin = strings.NewReader("go\n")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()
	lines := bufio.NewScanner(stdout)
	if !lines.Scan() || lines.Text() != "watching" {
		t.Fatalf("%s %s: helper says %q (%v)", mode, path, lines.Text(), lines.Err())
	}
	opened, got := open(), ""
	for lines.Scan() {
		if _, res, ok := strings.Cut(lines.Text(), "\t"); ok {
			got = res
		}
	}
	if got != want || opened != want {
		t.Errorf("%s %s: the reader got %q and the watched open %q, want %s for both", mode, path, got, opened, want)
	}
}

// lsmHelperPermit marks path for permission events, with files opened as mode
// says, and allows the one open it is asked about.
func lsmHelperPermit(mode, path string) error {
	files := uint(unix.O_RDONLY)
	if mode == "rw" {
		files = unix.O_RDWR
	}
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC, files)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD, unix.FAN_OPEN_PERM, unix.AT_FDCWD, path); err != nil {
		return err
	}
	fmt.Println("watching")
	if n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 10_000); n != 1 {
		return fmt.Errorf("no event: %d, %v", n, err)
	}
	var event unix.FanotifyEventMetadata
	if _, err := unix.Read(fd, (*[unsafe.Sizeof(event)]byte)(unsafe.Pointer(&event))[:]); err != nil {
		return err
	}
	defer func() { _ = unix.Close(int(event.Fd)) }()
	answer := unix.FanotifyResponse{Fd: event.Fd, Response: unix.FAN_ALLOW}
	_, err = unix.Write(fd, (*[unsafe.Sizeof(answer)]byte)(unsafe.Pointer(&answer))[:])
	return err
}

// A path that does not fit a key is matched by its first 255 bytes, for a policy with full
// coverage. One with standard coverage denies nothing there, and the operation is counted.
func testLSMLongPaths(t *testing.T, tm *TraceManager, l *lsmMaps, program []byte, denyDir, allowDir, fullDir string) {
	below := func(dir string, levels, length int) string {
		for range levels {
			dir = filepath.Join(dir, strings.Repeat("d", length))
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"read", "gone", "moved", "cut", "run"} {
			if err := os.WriteFile(filepath.Join(dir, name), program, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	events := []string{"openat", "execve", "unlink", "rename"}
	kill := func(id uint32, prefix, coverage string) *EnforcementPolicy {
		return lsmKill(id, EnforcementPolicy{EventTypes: events, MatchFilename: prefix, EnforcementCoverage: coverage})
	}
	edge := filepath.Join(below(allowDir, 5, 61), "read")
	other := filepath.Join(below(allowDir, 5, 62), "read")
	uid := uint32(54321)
	elsewhere := kill(5, allowDir+"/", "full")
	elsewhere.MatchUID = &uid
	tm.writeLSM(compileLSMTables(map[uint32]*EnforcementPolicy{
		1: kill(1, denyDir+"/", "standard"),
		2: kill(2, fullDir+"/", "full"),
		3: kill(3, edge[:lsmPathLen-1], "full"),
		4: kill(4, other[:lsmPathLen-2]+"!", "full"),
		5: elsewhere,
	}))
	for _, tc := range []struct {
		name          string
		dir           string
		levels        int
		length        int
		denied, count bool
	}{
		{"standard coverage", denyDir, 5, 60, false, true},
		{"full coverage", fullDir, 5, 60, true, false},
		{"no policy on the directory", t.TempDir(), 5, 60, false, false},
		{"full coverage, too many directories", fullDir, 40, 6, false, true},
	} {
		dir := below(tc.dir, tc.levels, tc.length)
		for hook, op := range map[string]string{
			"wafio_lsm_open": "open " + dir + "/read", "wafio_lsm_exec": "exec " + dir + "/run",
			"wafio_lsm_create": "create " + dir + "/new", "wafio_lsm_truncate": "truncate " + dir + "/cut",
			"wafio_lsm_unlink": "unlink " + dir + "/gone", "wafio_lsm_rename": "rename " + dir + "/moved " + dir + "/moved2",
			"wafio_lsm_link": "link " + dir + "/read " + dir + "/link",
		} {
			if !slices.Contains(l.attached, hook) {
				continue
			}
			before := sumPerCPU(l.stats, lsmStatUnsure)
			if got := runLSMHelper(t, []string{op}, nil)[0]; (got == "EPERM") != tc.denied {
				t.Errorf("%s: %s = %s, denied want %t", tc.name, op, got, tc.denied)
			}
			// Standard coverage has nothing to check on a link.
			counted := sumPerCPU(l.stats, lsmStatUnsure) > before
			if want := tc.count && (hook != "wafio_lsm_link" || tc.dir == fullDir); counted != want {
				t.Errorf("%s: %s: counted as unchecked %t, want %t", tc.name, op, counted, want)
			}
		}
	}
	// The first name of a rename being too long to know does not change how the second is
	// judged.
	if slices.Contains(l.attached, "wafio_lsm_rename") {
		long := below(t.TempDir(), 5, 60)
		if got := runLSMHelper(t, []string{"rename " + long + "/moved " + filepath.Join(denyDir, "from-long")}, nil)[0]; got != "EPERM" {
			t.Errorf("a long name moved to a denied one: %s", got)
		}
	}
	// A prefix of 255 bytes, the longest a policy has in the kernel, is compared to its end.
	got := runLSMHelper(t, []string{"rename " + edge + " " + edge + "2", "rename " + other + " " + other + "2"}, nil)
	if got[0] != "EPERM" || got[1] != "ok" {
		t.Errorf("a prefix of 255 bytes: %v", got)
	}
}

// A hook works in a scratch no other hook of its CPU holds, and gives up, without a
// denial, when all are held.
func TestKernelLSMScratchClaims(t *testing.T) {
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" || os.Geteuid() != 0 {
		t.Skip("needs root and WAFIO_TEST_BPF_DIR")
	}
	data, err := os.ReadFile(kernelLSMListPath)
	if err != nil || !slices.Contains(parseKernelLSMList(string(data)), "bpf") {
		t.Skipf("bpf is not in the kernel's LSM list (%q, %v): boot with lsm=...,bpf", data, err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	l, err := loadLSM(filepath.Join(dir, lsmObjectName), newLSMProtectedMap(t), newLSMTraceConfig(t, lsmTraceAll), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	tm := quietManager(l)
	t.Cleanup(tm.stopLSM)
	tmp := t.TempDir()
	tm.writeLSM(compileLSMTables(map[uint32]*EnforcementPolicy{
		1: lsmKill(1, EnforcementPolicy{EventTypes: []string{"unlink"}, MatchFilename: tmp + "/"}),
	}))
	scratch := l.coll.Maps["wafio_lsm_scratch"]
	// held is a scratch another hook claimed: it must stay as it is.
	held := bytes.Repeat([]byte{0xa5}, int(scratch.ValueSize()))
	copy(held, []byte{1, 0, 0, 0, 0, 0, 0, 0})
	cpus := cebpf.MustPossibleCPU()
	for claimed := range scratch.MaxEntries() + 1 {
		if claimed > 0 {
			if err := scratch.Put(claimed-1, slices.Repeat([][]byte{held}, cpus)); err != nil {
				t.Fatal(err)
			}
		}
		file, want := filepath.Join(tmp, "f"), "EPERM"
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if claimed == scratch.MaxEntries() {
			want = "ok"
		}
		before := sumPerCPU(l.stats, lsmStatUnsure)
		if got := runLSMHelper(t, []string{"unlink " + file}, nil)[0]; got != want {
			t.Errorf("%d scratches held: unlink = %s, want %s", claimed, got, want)
		}
		if unsure := sumPerCPU(l.stats, lsmStatUnsure) > before; unsure != (want == "ok") {
			t.Errorf("%d scratches held: counted as unchecked: %v", claimed, unsure)
		}
		for key := range claimed {
			var values [][]byte
			if err := scratch.Lookup(key, &values); err != nil {
				t.Fatal(err)
			}
			for cpu, v := range values {
				if !bytes.Equal(v, held) {
					t.Errorf("%d scratches held: a hook wrote to number %d on CPU %d", claimed, key, cpu)
				}
			}
		}
	}
}

// lsmScratchBusy reads the claim count of scratch key on each CPU.
func lsmScratchBusy(l *lsmMaps, key uint32) ([]uint64, error) {
	var values [][]byte
	if err := l.coll.Maps["wafio_lsm_scratch"].Lookup(key, &values); err != nil {
		return nil, err
	}
	var out []uint64
	for _, v := range values {
		out = append(out, binary.LittleEndian.Uint64(v))
	}
	return out, nil
}

// runLSMHelper runs ops in a child (TestLSMHelper) and returns one result per
// op. setup, when set, runs with the child's pid and start (USER_HZ ticks)
// before the child starts on the ops.
func runLSMHelper(t *testing.T, ops []string, setup func(pid uint32, ticks uint64)) []string {
	t.Helper()
	cmd := exec.Command(testBinary(t), "-test.run=^TestLSMHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), lsmHelperEnv+"="+strings.Join(ops, "\n"))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()
	if setup != nil {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", cmd.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		ticks, err := parseProcStatStartTicks(stat)
		if err != nil {
			t.Fatal(err)
		}
		setup(u32FromInt(cmd.Process.Pid), ticks)
	}
	if _, err := io.WriteString(stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	results := map[string]string{}
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		if op, res, ok := strings.Cut(sc.Text(), "\t"); ok {
			results[op] = res
		}
	}
	out := make([]string, len(ops))
	for i, op := range ops {
		if out[i] = results[op]; out[i] == "" {
			t.Fatalf("no result for %q", op)
		}
	}
	return out
}

// TestLSMHelper is the child of TestKernelLSMDenies, not a test of its own: it
// waits for the go-ahead, runs each op and prints "op<TAB>ok" or the errno.
func TestLSMHelper(t *testing.T) {
	spec := os.Getenv(lsmHelperEnv)
	if spec == "" {
		t.Skip("runs as the child of TestKernelLSMDenies")
	}
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	for _, op := range strings.Split(spec, "\n") {
		kind, arg, _ := strings.Cut(op, " ")
		var err error
		switch kind {
		case "open":
			var f *os.File
			if f, err = os.Open(arg); err == nil {
				_ = f.Close()
			}
		case "permit":
			mode, path, _ := strings.Cut(arg, " ")
			err = lsmHelperPermit(mode, path)
		case "connect":
			// A denial is EPERM at once; an unreachable public address would
			// otherwise wait out the kernel's SYN retries (about two minutes).
			var c net.Conn
			if c, err = net.DialTimeout("tcp", arg, 2*time.Second); err == nil {
				_ = c.Close()
			}
		case "judge":
			err = lsmHelperJudge(strings.Fields(arg))
		case "send":
			var c net.PacketConn
			if c, err = net.ListenPacket("udp", ":0"); err == nil {
				_, err = c.WriteTo([]byte{1}, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(arg)))
				_ = c.Close()
			}
		case "exec":
			var exit *exec.ExitError
			if err = exec.Command(arg).Run(); errors.As(err, &exit) {
				err = nil // it ran
			}
		case "bpf":
			err = lsmHelperBPF(arg)
		case "otrunc":
			var f *os.File
			if f, err = os.OpenFile(arg, os.O_WRONLY|os.O_TRUNC, 0); err == nil {
				_ = f.Close()
			}
		case "create":
			var f *os.File
			if f, err = os.OpenFile(arg, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
				_ = f.Close()
			}
		case "truncate":
			err = os.Truncate(arg, 0)
		case "unlink":
			err = unix.Unlink(arg) // not os.Remove: it tries rmdir after a failed unlink
		case "rename":
			from, to, _ := strings.Cut(arg, " ")
			err = os.Rename(from, to)
		case "link", "symlink":
			from, to, _ := strings.Cut(arg, " ")
			if kind == "link" {
				err = os.Link(from, to)
			} else {
				err = os.Symlink(from, to)
			}
		case "chmod":
			err = os.Chmod(arg, 0o600)
		case "chown":
			err = os.Chown(arg, os.Getuid(), os.Getgid())
		case "socket":
			err = lsmHelperSocket(arg)
		case "sleep":
			d, _ := time.ParseDuration(arg)
			time.Sleep(d)
		case "execself":
			// In place, so the exec is this process's own: it returns only
			// when denied.
			err = syscall.Exec(arg, []string{arg}, os.Environ())
		case "bpfmap":
			var m *cebpf.Map
			if m, err = cebpf.NewMap(&cebpf.MapSpec{Type: cebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}); err == nil {
				_ = m.Close()
			}
		}
		res := "ok"
		var errno syscall.Errno
		if errors.As(err, &errno) {
			res = unix.ErrnoName(errno)
		} else if err != nil {
			res = err.Error()
		}
		fmt.Printf("%s\t%s\n", op, res)
	}
}

// lsmHelperSocket opens a TCP socket from a thread named name.
// lsmHelperJudge changes the modes of two files over and over, and renames the second, for
// 4 seconds. The first change and the rename must be refused each time, the second never.
func lsmHelperJudge(files []string) error {
	calls := 0
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); calls++ {
		if err := os.Chmod(files[0], 0o600); !errors.Is(err, unix.EPERM) {
			return fmt.Errorf("round %d: a mode change that every version names: %v", calls, err)
		}
		if err := os.Chmod(files[1], 0o600); err != nil {
			return fmt.Errorf("round %d: a mode change that no version names: %v", calls, err)
		}
		if err := os.Rename(files[1], files[1]+".moved"); !errors.Is(err, unix.EPERM) {
			return fmt.Errorf("round %d: a rename that is armed: %v", calls, err)
		}
	}
	fmt.Println(calls, "rounds")
	return nil
}

func lsmHelperSocket(name string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	b := append([]byte(name), 0)
	if err := unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&b[0])), 0, 0, 0); err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err == nil {
		_ = unix.Close(fd)
	}
	return err
}

// lsmHelperBPF calls bpf(BPF_PROG_GET_NEXT_ID) from a thread named name.
func lsmHelperBPF(name string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	b := append([]byte(name), 0)
	if err := unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&b[0])), 0, 0, 0); err != nil {
		return err
	}
	var attr [16]byte
	_, _, errno := unix.Syscall(unix.SYS_BPF, uintptr(unix.BPF_PROG_GET_NEXT_ID), uintptr(unsafe.Pointer(&attr[0])), unsafe.Sizeof(attr))
	if errno == unix.EPERM {
		return errno
	}
	return nil // ENOENT or an id: not denied
}

// The whole agent path: the trace manager loads wafio_lsm.o next to
// wafio_trace.o, a Kill policy matched in userspace denies the open before it
// truncates the file (the kill alone comes after), and a kernel Kill rule
// (SIGKILL sent at syscall entry) denies the operation it was sent for.
func TestKernelLSMDeniesBeforeKill(t *testing.T) {
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" || os.Geteuid() != 0 || os.Getenv("WAFIO_EBPF_VM_SCENARIOS") != "1" {
		t.Skip("kills every bpf() caller for a moment: set WAFIO_EBPF_VM_SCENARIOS=1 as root inside a disposable VM, with WAFIO_TEST_BPF_DIR")
	}
	data, err := os.ReadFile(kernelLSMListPath)
	if err != nil || !slices.Contains(parseKernelLSMList(string(data)), "bpf") {
		t.Skipf("bpf is not in the kernel's LSM list (%q, %v): boot with lsm=...,bpf", data, err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	tm := NewTraceManager(TraceManagerConfig{ObjectPath: filepath.Join(dir, "wafio_trace.o"), LSMDeny: true}, log.New(io.Discard, "", 0))
	ctx, cancel := context.WithCancel(context.Background())
	if err := tm.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = tm.ReplacePolicies(nil)
		cancel()
		_ = tm.Stop()
	})
	blockingSettled(t, tm)
	if st := tm.Status(); st.LSMState != LSMStateActive {
		t.Fatalf("lsm_state = %q, want %q", st.LSMState, LSMStateActive)
	}
	if err := tm.UpdateConfig(TraceConfigAPI{Enabled: true, EventTypes: []string{"openat", "bpf", "execve"}, MinSeverity: "info", FilterSelf: true}); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "lsm-e2e")
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, self, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(op string) string {
		cmd := exec.Command(bin, "-test.run=^TestLSMHelper$", "-test.count=1")
		cmd.Env = append(os.Environ(), lsmHelperEnv+"="+op)
		cmd.Stdin = strings.NewReader("go\n")
		out, err := cmd.Output()
		return fmt.Sprintf("%v %s", err, strings.TrimSpace(string(out)))
	}

	// Matched in userspace: comm and path, so the LSM slot does the denying.
	if !slices.Contains(tm.lsm.Load().attached, "wafio_lsm_open") {
		t.Log("wafio_lsm_open not attached on this kernel (bpf_d_path): open case skipped")
	} else {
		victim := filepath.Join(tmp, "victim")
		if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 1, Name: "lsm e2e", Enabled: true, Action: "kill",
			EventTypes: []string{"openat"}, MatchComm: "lsm-e2e", MatchCommMode: CommMatchExact, MatchFilename: victim}}); err != nil {
			t.Fatal(err)
		}
		t.Logf("otrunc: %s", run("otrunc "+victim))
		if b, err := os.ReadFile(victim); err != nil || string(b) != "keep" {
			t.Errorf("the file the policy names was truncated: %q, %v", b, err)
		}
		// The slot denies, or, when the userspace kill landed while the open
		// was still in the kernel, the pending SIGKILL does.
		if st := tm.Status(); st.LSMPolicies != 1 || st.LSMDenied+st.LSMDeniedKilled == 0 {
			t.Errorf("lsm_policies = %d, lsm_denied = %d, lsm_denied_killed = %d", st.LSMPolicies, st.LSMDenied, st.LSMDeniedKilled)
		}
	}

	// A kernel rule (event type and severity only): bpf(BPF_MAP_CREATE) is
	// MEDIUM, above the floor of bpf, so no slot; the pending SIGKILL denies.
	l := tm.lsm.Load()
	before := sumPerCPU(l.stats, 1)
	if err := tm.ReplacePolicies([]EnforcementPolicy{{ID: 2, Name: "lsm e2e kernel", Enabled: true, Action: "kill",
		EventTypes: []string{"bpf"}, MinSeverity: "medium", KernelEnforce: true, KillAcknowledged: true}}); err != nil {
		t.Fatal(err)
	}
	if res := run("bpfmap x"); !strings.Contains(res, "killed") {
		t.Errorf("bpfmap child: %s, want killed", res)
	}
	if after := sumPerCPU(l.stats, 1); after <= before {
		t.Errorf("pending-SIGKILL denials %d -> %d, want an increase", before, after)
	}

	// A correlation chain with action kill, and no Kill policy at all: the
	// step before the last arms the exec, which fails, and the exec event
	// completes the chain, which kills the process.
	if err := tm.ReplacePolicies(nil); err != nil {
		t.Fatal(err)
	}
	mark1, mark2 := filepath.Join(tmp, "mark1"), filepath.Join(tmp, "mark2")
	for _, f := range []string{mark1, mark2} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tm.SetCorrelationRules([]*tracefilter.CorrelationRule{{
		ID: "e2e", Name: "E2E_Chain", Entity: tracefilter.CorrelateByProcess, MaxSpan: time.Minute, Action: tracefilter.CorrelationActionKill,
		Stages: []tracefilter.CorrelationStage{
			{Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "openat"}, {Field: "filename", Op: "eq", Value: mark1}}},
			{Within: time.Minute, Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "openat"}, {Field: "filename", Op: "eq", Value: mark2}}},
			{Within: time.Minute, Conditions: []tracefilter.CorrelationCondition{{Field: "event_name", Op: "eq", Value: "execve"}}},
		},
	}})
	ran := filepath.Join(tmp, "ran")
	lastStep := filepath.Join(tmp, "last-step")
	if err := os.WriteFile(lastStep, []byte("#!/bin/sh\necho x > "+ran+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 5.10 has no exec program to arm: the kill alone, which may come after
	// the program started.
	execHooked := slices.Contains(tm.lsm.Load().attached, "wafio_lsm_exec")
	// The kill can land before the exec reaches the hook: the kernel then
	// gives the exec up and no denial is counted. So the program must not run
	// in any attempt, and the arm must deny in one of them.
	for attempt := uint64(1); ; attempt++ {
		// The pause lets the agent read the second open before the exec: an arm
		// reaches a last step only once the agent has seen the step before it.
		res := run("open " + mark1 + "\nopen " + mark2 + "\nsleep 500ms\nexecself " + lastStep)
		t.Logf("chain, attempt %d: %s", attempt, res)
		if !waitFor(5*time.Second, func() bool { return tm.Status().CorrelationKills >= attempt }) {
			t.Fatalf("correlation_kills = %d after %d chains", tm.Status().CorrelationKills, attempt)
		}
		if !execHooked {
			break
		}
		if _, err := os.Stat(ran); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the last step of the chain ran (%v)", err)
		}
		st := tm.Status()
		if st.LSMDeniedArmed > 0 {
			break
		}
		if attempt == 10 {
			t.Fatalf("lsm_denied_armed = 0 and correlation_arms = %d after %d chains", st.CorrelationArms, attempt)
		}
	}
}

// The arm of a correlation chain denies its last step for one process, or
// for a cgroup, until it expires: exec, and connect to a public address only
// when the step names dest_scope public. Needs root, the objects and bpf in
// the kernel's LSM list.
func TestKernelLSMArms(t *testing.T) {
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if dir == "" || os.Geteuid() != 0 {
		t.Skip("needs root and WAFIO_TEST_BPF_DIR")
	}
	data, err := os.ReadFile(kernelLSMListPath)
	if err != nil || !slices.Contains(parseKernelLSMList(string(data)), "bpf") {
		t.Skipf("bpf is not in the kernel's LSM list (%q, %v): boot with lsm=...,bpf", data, err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	l, err := loadLSM(filepath.Join(dir, lsmObjectName), newLSMProtectedMap(t), newLSMTraceConfig(t, lsmTraceAll), t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	tm := quietManager(l)
	t.Cleanup(tm.stopLSM)
	tm.correlationKills.Store(true) // the gate is on with kill chains alone
	tm.writeLSM(compileLSMTables(nil))

	trueBin, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true binary")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	local := ln.Addr().String()
	// A public address without a way out: without the arm the connect fails with
	// EHOSTUNREACH, and no late reset from outside meets a later test.
	const public = "192.0.2.1:9"
	noWay := &netlink.Route{Dst: &net.IPNet{IP: net.IPv4(192, 0, 2, 1), Mask: net.CIDRMask(32, 32)}, Type: unix.RTN_UNREACHABLE}
	if err := netlink.RouteAdd(noWay); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.RouteDel(noWay) })
	armTask := func(hooks uint64, pub bool, rules ...string) func(pid uint32, ticks uint64) {
		return func(pid uint32, ticks uint64) {
			for _, id := range rules {
				spec := lsmArmSpec{Key: lsmArmKey{TGID: pid, StartTicks: ticks}, Hooks: hooks, Public: pub, Within: time.Minute}
				if err := tm.armLSM(spec, id, nil); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	both := func(pid uint32, ticks uint64) {
		armTask(1<<lsmHookExec, false, "exec-chain")(pid, ticks)
		armTask(1<<lsmHookConnect, true, "egress-chain")(pid, ticks)
	}
	denied := uint64(0)
	// 5.10 refuses bpf_d_path in the exec program: no exec arm there.
	if slices.Contains(l.attached, "wafio_lsm_exec") {
		// The process's own exec is denied, the exec of a child it forks is
		// not: the control plane counts the process's own steps only.
		got := runLSMHelper(t, []string{"exec " + trueBin, "execself " + trueBin}, armTask(1<<lsmHookExec, false, "exec-chain"))
		if got[0] == "EPERM" || got[1] != "EPERM" {
			t.Errorf("exec arm: %v", got)
		}
		// Two chains armed on one process: the union, with public narrowing
		// the connect only.
		got = runLSMHelper(t, []string{"connect " + local, "connect " + public, "execself " + trueBin}, both)
		if got[0] == "EPERM" || got[1] != "EPERM" || got[2] != "EPERM" {
			t.Errorf("two arms: %v", got)
		}
		denied += 3
	}
	ops := []string{"exec " + trueBin, "connect " + local, "connect " + public}
	got := runLSMHelper(t, ops, armTask(1<<lsmHookConnect, true, "egress-chain"))
	if got[0] == "EPERM" || got[1] == "EPERM" || got[2] != "EPERM" {
		t.Errorf("public connect arm: %v", got)
	}
	denied++
	// A chain whose last step is a rename does not deny a link.
	linked := t.TempDir() + "/link"
	got = runLSMHelper(t, []string{"symlink /x " + linked, "rename " + linked + " " + linked + "2"}, armTask(1<<lsmHookRename, false, "rename-chain"))
	if got[0] != "ok" || got[1] != "EPERM" {
		t.Errorf("rename arm: %v", got)
	}
	denied++
	// Disarmed again: nothing denied.
	got = runLSMHelper(t, ops, func(pid uint32, ticks uint64) {
		armTask(1<<lsmHookConnect, false, "egress-chain")(pid, ticks)
		if err := tm.disarmLSM(lsmArmKey{TGID: pid, StartTicks: ticks}, "egress-chain", nil); err != nil {
			t.Fatal(err)
		}
	})
	if slices.Contains(got, "EPERM") {
		t.Errorf("after disarm: %v", got)
	}
	// Released by the step that completed the chain: still denied for the
	// grace period (that step may not have reached its hook yet), then not.
	// The step reports denied only when the arm was in place before it.
	got = runLSMHelper(t, []string{"connect " + public}, func(pid uint32, ticks uint64) {
		key := lsmArmKey{TGID: pid, StartTicks: ticks}
		before, err := monotonicNow()
		if err != nil {
			t.Fatal(err)
		}
		armTask(1<<lsmHookConnect, false, "egress-chain")(pid, ticks)
		after, err := monotonicNow()
		if err != nil {
			t.Fatal(err)
		}
		if d, err := tm.releaseLSMArm(&TraceEvent{EventName: "connect", MonotonicNs: before}, key, "egress-chain", nil); err != nil || d {
			t.Errorf("step before the arm: denied %v, %v", d, err)
		}
		if d, err := tm.releaseLSMArm(&TraceEvent{EventName: "connect", MonotonicNs: after}, key, "egress-chain", nil); err != nil || !d {
			t.Errorf("step after the arm: denied %v, %v", d, err)
		}
		if d, _ := tm.releaseLSMArm(&TraceEvent{EventName: "openat", MonotonicNs: after}, key, "egress-chain", nil); d {
			t.Error("a step on a hook the arm does not cover reported denied")
		}
	})
	if got[0] != "EPERM" {
		t.Errorf("within the completion grace: %v", got)
	}
	denied++
	if lsmArmCompletionGrace > 10*time.Second {
		t.Fatalf("completion grace %s: the next check waits it out", lsmArmCompletionGrace)
	}
	got = runLSMHelper(t, []string{"connect " + public}, func(pid uint32, ticks uint64) {
		armTask(1<<lsmHookConnect, false, "egress-chain")(pid, ticks)
		if _, err := tm.releaseLSMArm(&TraceEvent{EventName: "connect"}, lsmArmKey{TGID: pid, StartTicks: ticks}, "egress-chain", nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(lsmArmCompletionGrace + 50*time.Millisecond)
	})
	if got[0] == "EPERM" {
		t.Errorf("after the completion grace: %v", got)
	}
	// Another process start under the same pid would not match: an arm for
	// the wrong start ticks denies nothing.
	got = runLSMHelper(t, ops, func(pid uint32, ticks uint64) { armTask(1<<lsmHookConnect, false, "egress-chain")(pid, ticks+1) })
	if slices.Contains(got, "EPERM") {
		t.Errorf("arm of another start: %v", got)
	}
	if _, _, _, armed := tm.lsmStatus(); armed != denied {
		t.Errorf("lsm_denied_armed = %d, want %d", armed, denied)
	}
	// Clearing every arm (new kill chains) leaves none behind.
	tm.clearLSMArms(nil, func() {})
	// The gate was on for the kill chains alone; without them it goes off.
	gate := func() uint32 {
		var ctl lsmCtl
		if err := l.ctl.Lookup(uint32(0), &ctl); err != nil {
			t.Fatal(err)
		}
		return ctl.Enabled
	}
	if gate() != 1 {
		t.Fatal("gate off with kill chains")
	}
	tm.correlationKills.Store(false)
	tm.refreshLSMEnabled()
	if gate() != 0 {
		t.Error("gate still on after the kill chains went")
	}
	tm.correlationKills.Store(true)
	tm.refreshLSMEnabled()

	// A cgroup arm reaches every process of the cgroup but this one (the
	// agent's pid is never denied).
	cg, err := ownCgroupID()
	if err != nil {
		t.Skipf("no cgroup v2 id: %v", err)
	}
	// Connect, not exec: an exec arm would stop this test starting its helper.
	if err := tm.armLSM(lsmArmSpec{Key: lsmArmKey{Cgroup: cg}, Hooks: 1 << lsmHookConnect, Public: true, Within: time.Minute}, "cgroup-chain", nil); err != nil {
		t.Fatal(err)
	}
	if got = runLSMHelper(t, ops, nil); got[0] == "EPERM" || got[1] == "EPERM" || got[2] != "EPERM" {
		t.Errorf("cgroup arm: %v", got)
	}
}

// ownCgroupID is the cgroup v2 id of this process: the inode of its cgroup
// directory.
func ownCgroupID() (uint64, error) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			var st unix.Stat_t
			if err := unix.Stat(filepath.Join("/sys/fs/cgroup", rest), &st); err != nil {
				return 0, err
			}
			return st.Ino, nil
		}
	}
	return 0, errors.New("no cgroup v2 line")
}
