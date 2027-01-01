//go:build linux

package integration

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wafio/wafio-agent-host/internal/ebpf"
)

const (
	lsmPort = "4444"
	// protectedLoop reads, writes and connects to what the policies name three
	// times a second until its input ends, and says which of them failed.
	protectedLoop = `while :; do r=
		{ :; } </etc/lab/x || r="$r read"
		{ echo y; } >/srv/d/standin/$$ || r="$r write"
		{ :; } 3<>/dev/tcp/127.0.0.1/` + lsmPort + ` || r="$r connect"
		echo "ok$r"; read -t 0.3 _; [ $? -gt 128 ] || exit 0; done`
	// packageInstall unpacks, renames, runs and removes files outside what the
	// policies name, one of them under a path of more than 255 bytes.
	packageInstall = `set -e
		b=/bin/busybox d=/srv/pkg/usr/bin long=/srv/pkg/$(printf %0200d 0)/$(printf %0100d 0)
		$b mkdir -p $d $long
		echo v >$d/conf.new; $b mv $d/conf.new $d/conf; $b truncate -s 0 $d/conf
		$b cp /bin/busybox $d/busybox.new; $b chmod 755 $d/busybox.new; $b chown 1:1 $d/busybox.new
		$b mv $d/busybox.new $d/busybox-tool
		$b ln $d/busybox-tool $d/busybox-link; $b ln -s busybox-tool $d/busybox-sym
		$d/busybox-sym true
		echo v >$long/f; $b rm $long/f $d/busybox-link
		echo installed`
)

// lsmLong is a path of more than 255 bytes under the watched folder.
var lsmLong = "/srv/d/" + strings.Repeat("a", 200) + "/" + strings.Repeat("b", 100) + "/f"

// tryOp makes the call a helper of the LSM test is asked for and prints its
// result: ok or the name of the error.
func tryOp(arg string) {
	f := strings.Fields(arg)
	a, b := f[1], f[len(f)-1]
	var err error
	switch f[0] {
	case "write":
		var fd int
		if fd, err = unix.Open(a, unix.O_WRONLY|unix.O_APPEND, 0); err == nil {
			_, err = unix.Write(fd, []byte("y"))
		}
	case "rewrite":
		_, err = unix.Open(a, unix.O_WRONLY|unix.O_TRUNC, 0)
	case "create":
		_, err = unix.Open(a, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0o600)
	case "truncate":
		err = unix.Truncate(a, 0)
	case "unlink":
		err = unix.Unlink(a)
	case "rename":
		err = unix.Rename(a, b)
	case "chmod":
		err = unix.Chmod(a, 0o777)
	case "link":
		err = unix.Link(a, b)
	case "symlink":
		err = unix.Symlink(a, b)
	case "exec":
		err = unix.Exec(a, []string{"sh", "-c", "echo ok; read x"}, nil)
	case "connect":
		to := netip.MustParseAddrPort(a)
		family, addr := unix.AF_INET6, unix.Sockaddr(&unix.SockaddrInet6{Port: int(to.Port()), Addr: to.Addr().As16()})
		if to.Addr().Is4() {
			family, addr = unix.AF_INET, &unix.SockaddrInet4{Port: int(to.Port()), Addr: to.Addr().As4()}
		}
		var fd int
		if fd, err = unix.Socket(family, unix.SOCK_STREAM, 0); err == nil {
			err = unix.Connect(fd, addr)
		}
	}
	var no unix.Errno
	if errors.As(err, &no) {
		fmt.Println(unix.ErrnoName(no))
		return
	}
	fmt.Println("ok")
}

// lsmOp is a call a process of the LSM test makes.
type lsmOp struct {
	name, try string
	took      func() bool // the call had its effect; nil where only its answer says so
	kill      bool        // the policies kill for it
	late      bool        // exec and open: not refused before kernel 5.11
	full      bool        // refused with full coverage only
	outside   bool        // no policy names it
}

func lsmStat(path string) os.FileInfo {
	info, err := os.Lstat(path) // a stat, never an open: the policies name opens
	if err != nil {
		return nil
	}
	return info
}

func lsmGone(path string) func() bool  { return func() bool { return lsmStat(path) == nil } }
func lsmThere(path string) func() bool { return func() bool { return lsmStat(path) != nil } }
func lsmSize(path string, n int64) func() bool {
	return func() bool { i := lsmStat(path); return i != nil && i.Size() == n }
}

// lsmListen counts the connections that reach addr.
func lsmListen(t *testing.T, addr string) *atomic.Int32 {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	n := &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
	return n
}

// lsmFiles makes the files of the calls again. The test removes and opens files
// for it, so no policy may be in force.
func lsmFiles(t *testing.T) {
	t.Helper()
	for _, dir := range []string{"/srv/d", "/srv/other", "/srv/pkg"} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"/srv/d/standin", "/srv/other", filepath.Dir(lsmLong)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod("/srv/d/standin", 0o777); err != nil { //nolint:gosec // G302: a lab folder a user writes to
		t.Fatal(err)
	}
	for _, file := range []string{"/srv/d/w", "/srv/d/o", "/srv/d/m", "/srv/d/t", "/srv/d/u", "/srv/d/c", "/srv/d/l", lsmLong,
		"/srv/other/r", "/srv/other/w", "/srv/other/u"} {
		if err := os.WriteFile(file, []byte("x"), 0o644); err != nil { //nolint:gosec // G306: lab files
			t.Fatal(err)
		}
	}
	busybox, err := os.ReadFile("/bin/busybox")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/srv/d/prog", busybox, 0o755); err != nil { //nolint:gosec // G306: a lab program
		t.Fatal(err)
	}
}

// denyPolicies are a Kill, Alert or Simulate policy on the files under the terms
// and one on connections to lsmPort.
func denyPolicies(action, coverage, files string) []ebpf.EnforcementPolicy {
	return []ebpf.EnforcementPolicy{
		{ID: 1, Name: "files", Enabled: true, EventTypes: []string{"openat", "unlink", "rename", "chmod", "execve"},
			MatchFilename: files, Action: action, KillAcknowledged: true, EnforcementCoverage: coverage},
		{ID: 2, Name: "port", Enabled: true, EventTypes: []string{"connect"},
			MatchDestPort: lsmPort, Action: action, KillAcknowledged: true, EnforcementCoverage: coverage},
	}
}

func (h *killLab) status(t *testing.T) (s ebpf.TraceStatus) {
	t.Helper()
	if err := json.Unmarshal(h.api(t, http.MethodGet, "/api/ebpf/trace/status"), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// try makes every call at once and checks which are refused, which have their
// effect, which processes die, and what the log and the status count. The kill
// can be there before the call returns: that process answers nothing, and the
// count says whether the kernel refused it. A kill that is there before the call
// reaches the kernel's check refuses it too, whatever the policies name.
func (h *killLab) try(t *testing.T, ops []lsmOp, refuses func(lsmOp) bool, kills bool) {
	t.Helper()
	running := !h.agent.ended()
	var before ebpf.TraceStatus
	if running {
		h.clearLog(t)
		before = h.status(t)
	}
	procs := make([]*labProc, len(ops))
	for i, op := range ops {
		procs[i] = h.helper(t, "try", op.try, "", "")
	}
	for i, p := range procs {
		if !within(20*time.Second, func() bool { return p.text() != "" || p.ended() }) {
			t.Fatalf("%s: no answer", ops[i].name)
		}
	}
	dies := func(op lsmOp) bool { return kills && op.kill && !op.outside }
	within(15*time.Second, func() bool {
		for i, p := range procs {
			if dies(ops[i]) && !p.ended() {
				return false
			}
		}
		return true
	})
	time.Sleep(time.Second) // a kill that should not happen has happened by now

	var refused, killed, undone []string
	wanted, mayAdd, mayMiss := uint64(0), uint64(0), uint64(0)
	for i, op := range ops {
		p := procs[i]
		got := strings.TrimSpace(p.text())
		if got == "EPERM" {
			refused = append(refused, op.name)
		}
		if p.killed() {
			killed = append(killed, op.name)
		}
		if op.took != nil && !op.took() {
			undone = append(undone, op.name)
		}
		unanswered := got == "" && p.killed()
		if unanswered && !refuses(op) {
			mayAdd++
		}
		if refuses(op) {
			wanted++
			// With a kill pending the kernel can end an exec while it copies the
			// arguments, before its check: nothing runs and nothing counts.
			if unanswered && strings.HasPrefix(op.try, "exec") {
				mayMiss++
			}
			if got != "EPERM" && !unanswered || op.took != nil && op.took() {
				t.Errorf("%s: not refused: answered %q", op.name, got)
			}
		} else if got != "ok" && !unanswered || got == "ok" && op.took != nil && !within(5*time.Second, op.took) {
			t.Errorf("%s: answered %q, or had no effect", op.name, got)
		}
		if dies(op) != p.killed() && (dies(op) || !kills || op.outside) {
			t.Errorf("%s: killed %v", op.name, p.killed())
		}
		if dies(op) && !h.logged(t, p.pid(), func(e ebpf.EnforcementLogEntry) bool { return e.Action == "kill" && e.Success }) {
			t.Errorf("%s: no kill in the log", op.name)
		}
	}
	for _, p := range procs {
		_ = p.stdin.Close()
		<-p.done
	}
	t.Logf("refused: %s", strings.Join(refused, ", "))
	t.Logf("killed: %s", strings.Join(killed, ", "))
	t.Logf("no effect: %s", strings.Join(undone, ", "))
	if !running {
		return
	}
	after := h.status(t)
	byPolicy := after.LSMDenied - before.LSMDenied
	pending := after.LSMDeniedKilled - before.LSMDeniedKilled
	t.Logf("counted: lsm_denied %d, lsm_denied_killed %d, lsm_unsure %d", byPolicy, pending, after.LSMUnsure-before.LSMUnsure)
	// A call that answered counts once. One whose process was killed before the answer
	// had no effect either, but counts only if it reached the kernel's check: with the
	// SIGKILL already pending the kernel can give it up first, as execve does while it
	// copies the arguments. Nothing counts where nothing is refused.
	if wanted == 0 {
		mayAdd = 0
	}
	if n := byPolicy + pending; n+mayMiss < wanted || n > wanted+mayAdd || byPolicy > wanted || wanted > 0 && byPolicy == 0 {
		t.Errorf("%d calls to refuse, counted %d by policy and %d with a pending kill", wanted, byPolicy, pending)
	}
}

// The agent program with denial on: a Kill policy also fails the call, for what
// it names alone and only while the agent runs.
func TestVMScenarioAgentLSMDeny(t *testing.T) {
	bin, programs := os.Getenv("WAFIO_TEST_AGENT"), os.Getenv("WAFIO_TEST_SLOW_IMAGE")
	if bin == "" || programs == "" {
		t.Skip("set WAFIO_TEST_AGENT and WAFIO_TEST_SLOW_IMAGE in the kernel lab")
	}
	list, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		t.Fatal(err)
	}
	bpfLSM := slices.Contains(strings.Split(strings.TrimSpace(string(list)), ","), "bpf")
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		t.Fatal(err)
	}
	var major, minor int
	if _, err := fmt.Sscanf(unix.ByteSliceToString(uts.Release[:]), "%d.%d", &major, &minor); err != nil {
		t.Fatal(err)
	}
	old := major == 5 && minor < 11

	h := newKillLab(t, bin)
	// The stand-ins run from ext4, as installed programs do: the kernel
	// recognises them at exec.
	slowDisk(t, programs, 0)
	shell, err := os.ReadFile("/usr/sbin/sshd")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("/srv/home", 0o755); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		"/bin/bash": shell, "/etc/lab/x": nil, "/etc/profile": []byte("P=1\n"), "/srv/home/.profile": []byte("Q=1\n"),
	} {
		if err := os.WriteFile(path, data, 0o755); err != nil { //nolint:gosec // G306: lab files
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(path) })
	}
	t.Cleanup(func() { _ = os.RemoveAll("/srv") })
	unit := unitCgroupFD(t)
	accepted4, accepted6 := lsmListen(t, "127.0.0.1:"+lsmPort), lsmListen(t, "[::1]:"+lsmPort)
	reached := func(n *atomic.Int32) func() bool {
		seen := n.Load()
		return func() bool { return n.Load() > seen }
	}
	// The calls, made anew each time: a connection counts from here on. A policy
	// with standard coverage refuses a rename onto a named path and leaves the
	// process alive; with full coverage it kills too.
	calls := func(fullCoverage bool) []lsmOp {
		return []lsmOp{
			{name: "open for writing", try: "write /srv/d/w", took: lsmSize("/srv/d/w", 2), kill: true, late: true},
			{name: "truncating open", try: "rewrite /srv/d/o", took: lsmSize("/srv/d/o", 0), kill: true},
			{name: "creating open", try: "create /srv/d/new", took: lsmThere("/srv/d/new"), kill: true},
			{name: "truncate", try: "truncate /srv/d/t", took: lsmSize("/srv/d/t", 0)},
			{name: "unlink", try: "unlink /srv/d/u", took: lsmGone("/srv/d/u"), kill: true},
			{name: "rename onto", try: "rename /srv/other/r /srv/d/r", took: lsmThere("/srv/d/r"), kill: fullCoverage},
			{name: "rename away", try: "rename /srv/d/m /srv/other/m", took: lsmThere("/srv/other/m"), kill: true},
			{name: "chmod", try: "chmod /srv/d/c", took: func() bool { i := lsmStat("/srv/d/c"); return i != nil && i.Mode().Perm() == 0o777 }, kill: true},
			{name: "exec", try: "exec /srv/d/prog", kill: true, late: true},
			{name: "connect IPv4", try: "connect 127.0.0.1:" + lsmPort, took: reached(accepted4), kill: true},
			{name: "connect IPv6", try: "connect [::1]:" + lsmPort, took: reached(accepted6), kill: true},
			{name: "link", try: "link /srv/d/l /srv/other/alias", took: lsmThere("/srv/other/alias"), full: true},
			{name: "symlink", try: "symlink /etc/x /srv/d/s", took: lsmThere("/srv/d/s"), full: true},
			{name: "unlink, long path", try: "unlink " + lsmLong, took: lsmGone(lsmLong), kill: true, full: true},
			{name: "write outside", try: "write /srv/other/w", took: lsmSize("/srv/other/w", 2), outside: true},
			{name: "unlink outside", try: "unlink /srv/other/u", took: lsmGone("/srv/other/u"), outside: true},
		}
	}
	nothing := func(lsmOp) bool { return false }
	full := func(op lsmOp) bool { return !op.outside && (!op.late || !old) }
	standard := func(op lsmOp) bool { return full(op) && !op.full }

	apply := func(t *testing.T, ownEvents bool, policies []ebpf.EnforcementPolicy) string {
		t.Helper()
		id := h.plane.set(t, ownEvents, policies...)
		h.plane.wait(t, id)
		return id
	}
	inKernel := func(t *testing.T, ids ...uint32) {
		t.Helper()
		if !within(10*time.Second, func() bool { return slices.Equal(h.status(t).LSMPolicyIDs, ids) }) {
			t.Fatalf("policies in the kernel: %v, want %v (%+v)", h.status(t).LSMPolicyIDs, ids, h.status(t))
		}
	}
	// fresh makes the files anew with no policy in force, then applies policies.
	fresh := func(t *testing.T, ownEvents bool, policies []ebpf.EnforcementPolicy) string {
		t.Helper()
		apply(t, false, []ebpf.EnforcementPolicy{})
		inKernel(t)
		lsmFiles(t)
		return apply(t, ownEvents, policies)
	}
	state := func(t *testing.T, want string) {
		t.Helper()
		var s ebpf.TraceStatus
		if !within(10*time.Second, func() bool { s = h.status(t); return s.Running && s.LSMState == want }) {
			t.Fatalf("running %v, lsm_state %q, want %q", s.Running, s.LSMState, want)
		}
	}
	agentLog := func() string {
		data, _ := os.ReadFile(filepath.Join(h.dir, "agent.log"))
		return string(data)
	}
	killPolicies := denyPolicies("kill", "standard", "/srv/d/")
	base := h.args

	lsmFiles(t)
	id := h.plane.set(t, false, killPolicies...)
	h.args = append(slices.Clone(base), "--lsm-deny")
	h.startAgent(t)
	h.plane.wait(t, id)
	connected := time.Now()
	h.args = base

	if !bpfLSM {
		state(t, ebpf.LSMStateKernelLacksBPF)
		inKernel(t)
		h.try(t, calls(false), nothing, true)
		if !strings.Contains(agentLog(), "BPF-LSM is not active in this kernel") {
			t.Error("the agent did not say why it refuses nothing")
		}
		h.stopAgent(t)
		return
	}

	t.Run("standard", func(t *testing.T) {
		state(t, ebpf.LSMStateActive)
		inKernel(t, 1, 2)
		h.try(t, calls(false), standard, true)
		if !strings.Contains(agentLog(), "2 Kill policies deny in the kernel: [1 2]") {
			t.Error("the agent log does not name the policies that deny")
		}
	})
	t.Run("full", func(t *testing.T) {
		fresh(t, false, denyPolicies("kill", "full", "/srv/d/"))
		inKernel(t, 1, 2)
		h.try(t, calls(true), full, true)
	})
	t.Run("alert and simulate", func(t *testing.T) {
		quiet := denyPolicies("alert", "full", "/srv/d/")
		for _, p := range denyPolicies("simulate", "full", "/srv/d/") {
			p.ID += 2
			quiet = append(quiet, p)
		}
		fresh(t, false, quiet)
		inKernel(t)
		h.try(t, calls(true), nothing, false)
	})

	t.Run("never refused", func(t *testing.T) {
		apply(t, false, []ebpf.EnforcementPolicy{})
		inKernel(t)
		lsmFiles(t)
		waf := program("/usr/local/bin/wafio-waf-agent", protectedLoop, labUser)
		waf.SysProcAttr.UseCgroupFD, waf.SysProcAttr.CgroupFD = true, unit
		standIns := map[string]*labProc{}
		for name, cmd := range map[string]*exec.Cmd{
			"sshd":      program("/usr/sbin/sshd", protectedLoop, 0),
			"dockerd":   program("/usr/bin/dockerd", protectedLoop, 0),
			"WAF agent": waf,
		} {
			cmd.Stderr = os.Stderr
			standIns[name] = h.start(t, cmd)
		}
		// As on a host, the daemons run before the policy comes. One that an
		// unprotected process starts is in the kernel's set at the next refresh.
		if !within(10*time.Second, func() bool { return h.status(t).ProtectedTGIDs >= len(standIns) }) {
			t.Fatalf("protected processes: %d", h.status(t).ProtectedTGIDs)
		}
		id := apply(t, true, denyPolicies("kill", "full", "/srv/d/,/etc/lab/,/etc/hosts"))
		inKernel(t, 1, 2)
		before := h.status(t)
		from := map[string]int32{}
		for name, p := range standIns {
			from[name] = p.lines.Load()
		}

		login := exec.Command("/bin/bash", "--login", "-c", "echo $P$Q")
		login.Env = []string{"HOME=/srv/home"}
		if out, err := login.CombinedOutput(); err != nil || string(out) != "11\n" {
			t.Errorf("login shell: %q %v", out, err)
		}
		install := exec.Command("/bin/bash", "--norc", "--noprofile", "-c", packageInstall)
		if out, err := install.CombinedOutput(); err != nil || string(out) != "installed\n" {
			t.Errorf("package install: %q %v", out, err)
		}

		// A changed /etc/hosts is read again when the agent reconnects, once the
		// copy the agent holds is 5 s old.
		time.Sleep(time.Until(connected.Add(6 * time.Second)))
		changed := time.Now().Add(time.Hour)
		if err := os.Chtimes("/etc/hosts", changed, changed); err != nil {
			t.Fatal(err)
		}
		h.clearLog(t)
		h.plane.drain()
		h.plane.drop <- struct{}{}
		h.plane.wait(t, id)
		if !h.logged(t, h.agent.pid(), func(e ebpf.EnforcementLogEntry) bool {
			return !e.Success && strings.Contains(e.FailureReason, "the agent itself")
		}) || h.agent.ended() {
			t.Errorf("the agent: ended %v, or no refused kill of itself", h.agent.ended())
		}

		for name, p := range standIns {
			within(30*time.Second, func() bool { return p.lines.Load() >= from[name]+8 || p.ended() })
			out := p.text()
			if p.ended() || p.lines.Load() < from[name]+8 || out != strings.Repeat("ok\n", strings.Count(out, "\n")) {
				t.Errorf("%s: ended %v, said %q", name, p.ended(), out)
			}
		}
		after := h.status(t)
		if n := after.LSMDenied + after.LSMDeniedKilled - before.LSMDenied - before.LSMDeniedKilled; n != 0 {
			t.Errorf("%d calls refused to processes that are protected or not named", n)
		}
		// The same calls of another process are refused: the policies were in force.
		h.try(t, []lsmOp{{name: "creating open", try: "create /srv/d/new", took: lsmThere("/srv/d/new"), kill: true}}, standard, true)
		for name, p := range standIns {
			_ = p.stdin.Close()
			if !within(10*time.Second, p.ended) || !p.cmd.ProcessState.Success() {
				t.Errorf("%s: %v", name, p.cmd.ProcessState)
			}
		}
	})

	t.Run("no agent", func(t *testing.T) {
		h.env = []string{"WAFIO_LSM_DENY=1"} // as a host sets it
		id := fresh(t, false, killPolicies)
		for _, end := range []struct {
			how string
			end func()
		}{
			{"stopped", func() { h.stopAgent(t) }},
			{"killed", func() {
				_ = h.agent.cmd.Process.Kill()
				<-h.agent.done
			}},
		} {
			end.end()
			t.Log("the agent is " + end.how)
			lsmFiles(t)
			h.try(t, calls(false), nothing, false)
			lsmFiles(t)
			t.Log("and started again")
			h.plane.drain()
			h.startAgent(t)
			h.plane.wait(t, id)
			state(t, ebpf.LSMStateActive)
			inKernel(t, 1, 2)
			h.try(t, calls(false), standard, true)
		}
	})

	t.Run("turned off", func(t *testing.T) {
		id := fresh(t, false, killPolicies)
		h.stopAgent(t)
		lsmFiles(t)
		h.env = []string{"WAFIO_LSM_DENY=0"}
		h.plane.drain()
		h.startAgent(t)
		h.plane.wait(t, id)
		state(t, ebpf.LSMStateOff)
		inKernel(t)
		h.try(t, calls(false), nothing, true)
	})
	h.stopAgent(t)
}
