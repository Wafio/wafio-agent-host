//go:build linux

package integration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"

	"github.com/wafio/wafio-agent-host/internal/agent"
	"github.com/wafio/wafio-agent-host/internal/ebpf"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

const (
	labHelperEnv = "WAFIO_LAB_HELPER"
	labAPI       = "127.0.0.1:18400"
	labUser      = 999
	labLogin     = 998 // the account sshd, which talks to a client before the login
	// labCloudAgent is a built-in protected path.
	labCloudAgent = "/usr/local/qcloud/YunJing/YDEyes/YDService"
	// standInLoop opens a file under /etc three times a second until its input ends.
	standInLoop = `while :; do : </etc/lab/x; echo opened; read -t 0.3 _; [ $? -gt 128 ] || exit 0; done`
	// execLoop runs itself again after each open.
	execLoop = `: </etc/lab/x; exec "$0" --norc --noprofile -c "$1" "$0" "$1"`
)

// TestMain runs a helper process of a test instead of the tests when asked to.
func TestMain(m *testing.M) {
	if op, path, ok := strings.Cut(os.Getenv(labHelperEnv), " "); ok {
		labHelper(op, path)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// labHelper opens path, reads the fanotify events of it or makes a call of the
// LSM test, prints a line for each and lives until its input ends.
func labHelper(op, path string) {
	switch op {
	case "try":
		tryOp(path)
	case "over", "apart": // runs standInLoop from path in a mount namespace of its own, as a container can
		runtime.LockOSThread()
		err := errors.Join(unix.Unshare(unix.CLONE_NEWNS),
			unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
		if err == nil && op == "over" { // with /srv/shell mounted over it
			err = unix.Mount("/srv/shell", path, "", unix.MS_BIND, "")
		}
		if err == nil {
			err = unix.Exec(path, program(path, standInLoop, 0).Args, os.Environ())
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	case "login": // runs standInLoop from path as the account sshd, as OpenSSH does for a client before the login
		err := errors.Join(syscall.Setgid(labLogin), syscall.Setuid(labLogin))
		if err == nil {
			err = unix.Exec(path, program(path, standInLoop, 0).Args, os.Environ())
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	case "open", "create":
		dirfd, flags := unix.AT_FDCWD, unix.O_RDONLY
		if dir := os.Getenv("WAFIO_LAB_DIRFD"); dir != "" {
			dirfd, _ = unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY, 0)
		}
		if op == "create" {
			flags = unix.O_WRONLY | unix.O_CREAT
		}
		_, _ = unix.Openat(dirfd, path, flags, 0o600) // a missing file is a case too
		fmt.Println("opened")
	case "fanotify":
		fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC, unix.O_RDONLY)
		if err == nil {
			err = unix.FanotifyMark(fd, unix.FAN_MARK_ADD, unix.FAN_OPEN, unix.AT_FDCWD, path)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("watching")
		go func() {
			buf := make([]byte, 4096)
			for {
				n, err := unix.Read(fd, buf) // the kernel opens the file for this reader
				if err != nil {
					os.Exit(1)
				}
				for off := 0; off < n; {
					event := (*unix.FanotifyEventMetadata)(unsafe.Pointer(&buf[off]))
					_ = unix.Close(int(event.Fd))
					fmt.Println("opened")
					off += int(event.Event_len)
				}
			}
		}()
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// labProc is a process of a test. It keeps and counts what the process prints.
type labProc struct {
	cmd   *exec.Cmd
	stdin io.Closer
	done  chan struct{}
	lines atomic.Int32
	mu    sync.Mutex
	out   []byte
}

func (p *labProc) Write(b []byte) (int, error) {
	p.mu.Lock()
	p.out = append(p.out, b...)
	p.mu.Unlock()
	p.lines.Add(int32(bytes.Count(b, []byte("\n")))) //nolint:gosec // G115: a few lines
	return len(b), nil
}

func (p *labProc) text() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return string(p.out)
}

func newProc(cmd *exec.Cmd) (*labProc, error) {
	p := &labProc{cmd: cmd, done: make(chan struct{})}
	cmd.Stdout = p
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p.stdin = stdin
	go func() { _ = cmd.Wait(); close(p.done) }()
	return p, nil
}

func (p *labProc) pid() uint32 { return uint32(p.cmd.Process.Pid) } //nolint:gosec // G115: a PID

func (p *labProc) ended() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// killed reports whether SIGKILL ended the process.
func (p *labProc) killed() bool {
	if !p.ended() {
		return false
	}
	status, _ := p.cmd.ProcessState.Sys().(syscall.WaitStatus)
	return status.Signaled() && status.Signal() == syscall.SIGKILL
}

// within polls done until it reports true, for at most d.
func within(d time.Duration, done func() bool) bool {
	for end := time.Now().Add(d); !done(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}

// policyPlane is a control plane that sends the current bundle on every connect
// and each time it changes.
type policyPlane struct {
	agentv1.UnimplementedAgentControlServer
	mu     sync.Mutex
	bundle *agentv1.BundleUpdate
	change chan struct{}
	drop   chan struct{} // ends the stream
	acks   chan *agentv1.CommandAck
}

func (p *policyPlane) Stream(s grpc.BidiStreamingServer[agentv1.AgentMessage, agentv1.ServerMessage]) error {
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for {
			m, err := s.Recv()
			if err != nil {
				return
			}
			if ack := m.GetAck(); ack != nil && strings.HasPrefix(ack.CommandId, "lab-") {
				p.acks <- ack
			}
		}
	}()
	for {
		p.mu.Lock()
		bundle := p.bundle
		p.mu.Unlock()
		if bundle != nil {
			if err := s.Send(&agentv1.ServerMessage{Kind: &agentv1.ServerMessage_Bundle{Bundle: bundle}}); err != nil {
				return err
			}
		}
		select {
		case <-p.change:
		case <-p.drop:
			return nil
		case <-ended:
			return nil
		}
	}
}

func (p *policyPlane) drain() {
	for len(p.acks) > 0 {
		<-p.acks
	}
}

// set makes policies the current ones. ownEvents also turns on the trace
// events of the agent itself.
func (p *policyPlane) set(t *testing.T, ownEvents bool, policies ...ebpf.EnforcementPolicy) string {
	t.Helper()
	sections := map[string]any{"trace_policies": policies}
	if ownEvents {
		sections["ebpf_state"] = map[string]any{"trace_config": ebpf.TraceConfigAPI{Enabled: true, MinSeverity: "info"}}
	}
	data, err := json.Marshal(sections)
	if err != nil {
		t.Fatal(err)
	}
	p.drain()
	p.mu.Lock()
	generation := p.bundle.GetGeneration() + 1
	id := fmt.Sprintf("lab-%d", generation)
	p.bundle = &agentv1.BundleUpdate{CommandId: id, Generation: generation, BundleJson: data}
	p.mu.Unlock()
	select {
	case p.change <- struct{}{}:
	default:
	}
	return id
}

// wait returns once the agent has applied the bundle id.
func (p *policyPlane) wait(t *testing.T, id string) {
	t.Helper()
	for deadline := time.After(60 * time.Second); ; {
		select {
		case ack := <-p.acks:
			if ack.CommandId != id {
				continue
			}
			if !ack.Ok {
				t.Fatalf("the agent refused the policies: %s", ack.Error)
			}
			return
		case <-deadline:
			t.Fatalf("no acknowledgement of %s", id)
		}
	}
}

func openPolicy(id uint32, path, action, coverage string) ebpf.EnforcementPolicy {
	return ebpf.EnforcementPolicy{ID: id, Name: path, Enabled: true, EventTypes: []string{"openat"}, MatchFilename: path,
		Action: action, KillAcknowledged: true, EnforcementCoverage: coverage}
}

// watched are the policies of the folder and the file that openTree makes.
func watched(action, coverage string) []ebpf.EnforcementPolicy {
	return []ebpf.EnforcementPolicy{openPolicy(1, "/srv/w/", action, coverage), openPolicy(2, "/srv/f/secret", action, coverage)}
}

// killLab is the agent program, its control plane and the processes around it.
type killLab struct {
	t     *testing.T
	plane *policyPlane
	bin   string
	args  []string
	env   []string // beside the environment of the test
	dir   string
	agent *labProc
}

// asUnit runs start on a thread with the capability bounding set of the shipped
// unit, which a process it starts inherits.
func asUnit(start func() error) error {
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends here
		keep := []int{unix.CAP_BPF, unix.CAP_NET_ADMIN, unix.CAP_SYS_ADMIN, unix.CAP_PERFMON, unix.CAP_KILL,
			unix.CAP_SYS_RESOURCE, unix.CAP_SYS_PTRACE}
		for c := range unix.CAP_LAST_CAP + 1 {
			if slices.Contains(keep, c) {
				continue
			}
			if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
				done <- err
				return
			}
		}
		done <- start()
	}()
	return <-done
}

// startAgent starts the agent with the capabilities of its unit and a mount
// namespace of its own.
func (h *killLab) startAgent(t *testing.T) {
	t.Helper()
	log, err := os.OpenFile(filepath.Join(h.dir, "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	cmd := exec.Command(h.bin, h.args...) //nolint:gosec // G204: the lab's own build
	cmd.Env = append(append(os.Environ(), "WAFIO_FIREWALL_STATE_FILE="+filepath.Join(h.dir, "state.json")), h.env...)
	cmd.Stderr = log
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	// Started with a small memlock limit, which the agent raises itself: before
	// kernel 5.11 its maps do not fit in it.
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: 64 << 10, Max: limit.Max}); err != nil {
		t.Fatal(err)
	}
	err = asUnit(func() (err error) { h.agent, err = newProc(cmd); return err })
	if restore := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &limit); err != nil || restore != nil {
		t.Fatal(err, restore)
	}
	p := h.agent
	h.t.Cleanup(func() { _ = p.cmd.Process.Kill(); <-p.done })
}

func (h *killLab) stopAgent(t *testing.T) {
	t.Helper()
	_ = h.agent.cmd.Process.Signal(syscall.SIGTERM)
	if !within(30*time.Second, h.agent.ended) {
		t.Fatal("the agent did not stop")
	}
	if !h.agent.cmd.ProcessState.Success() {
		t.Errorf("the agent ended with %v", h.agent.cmd.ProcessState)
	}
}

// start runs cmd until the end of the whole test at the latest.
func (h *killLab) start(t *testing.T, cmd *exec.Cmd) *labProc {
	t.Helper()
	p, err := newProc(cmd)
	if err != nil {
		t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = p.cmd.Process.Kill(); <-p.done })
	return p
}

func (h *killLab) helper(t *testing.T, op, path, cwd, dirfd string) *labProc {
	t.Helper()
	cmd := exec.Command(os.Args[0])                                                                  //nolint:gosec // G204: this test binary
	cmd.Env = append(os.Environ(), "TZ=UTC", labHelperEnv+"="+op+" "+path, "WAFIO_LAB_DIRFD="+dirfd) // TZ: no read of /etc/localtime
	cmd.Dir = cwd
	cmd.Stderr = os.Stderr
	return h.start(t, cmd)
}

// program runs a copy of bash at path as uid with script.
func program(path, script string, uid uint32) *exec.Cmd {
	cmd := exec.Command(path, "--norc", "--noprofile", "-c", script, path, script) //nolint:gosec // G204: the lab's own copy
	if uid != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	}
	return cmd
}

func (h *killLab) api(t *testing.T, method, path string) []byte {
	t.Helper()
	token, err := os.ReadFile(filepath.Join(h.dir, "token"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(method, "http://"+labAPI+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("local API: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("local API %s: %d %v", path, res.StatusCode, err)
	}
	return body
}

func (h *killLab) log(t *testing.T) (entries []ebpf.EnforcementLogEntry) {
	t.Helper()
	if err := json.Unmarshal(h.api(t, http.MethodGet, "/api/ebpf/trace/enforcement-log?limit=2000"), &entries); err != nil {
		t.Fatal(err)
	}
	return entries
}

func (h *killLab) clearLog(t *testing.T) {
	t.Helper()
	h.api(t, http.MethodDelete, "/api/ebpf/trace/enforcement-log")
}

// logged waits for a log entry of pid that ok accepts.
func (h *killLab) logged(t *testing.T, pid uint32, ok func(ebpf.EnforcementLogEntry) bool) bool {
	t.Helper()
	return within(20*time.Second, func() bool {
		return slices.ContainsFunc(h.log(t), func(e ebpf.EnforcementLogEntry) bool { return e.Event.PID == pid && ok(e) })
	})
}

// openCase is one way to open a file.
type openCase struct {
	name, cwd, path, dirfd string
	kill                   bool   // a standard policy kills it
	reached                string // the file a link leads to: only a full policy matches it
}

// openTree makes the files under /srv and lists the ways to open them.
func openTree(t *testing.T) []openCase {
	t.Helper()
	deep := func(base string, n int) string { return base + strings.Repeat("/d", n) }
	deep13, deep20, out := deep("/srv/w", 13), deep("/srv/w", 20), deep("/srv/other", 13)
	for _, dir := range []string{"/srv/w/sub", "/srv/wx", "/srv/f", deep20, out} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"/srv/w/secret", "/srv/wx/secret", "/srv/other/secret", "/srv/other/file",
		"/srv/f/secret", "/srv/f/secret.bak", "/srv/f/other", deep13 + "/f", deep20 + "/f", out + "/f"} {
		if err := os.WriteFile(file, []byte("x"), 0o644); err != nil { //nolint:gosec // G306: lab files
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{"/srv/lnk": "/srv/w", "/srv/lfile": "/srv/w/secret",
		"/srv/w/out": "/srv/other/file", "/srv/lsecret": "/srv/f/secret", out + "/back": "/srv/w"} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.RemoveAll("/srv") })
	const secret, file = "/srv/w/secret", "/srv/f/secret"
	return []openCase{
		{name: "plain path", path: secret, kill: true},
		{name: "relative", cwd: "/srv/w", path: "secret", kill: true},
		{name: "relative from above", cwd: "/srv", path: "w/secret", kill: true},
		{name: "dot dot", cwd: "/srv/w/sub", path: "../secret", kill: true},
		{name: "doubled slash and dot", path: "/srv//w/./secret", kill: true},
		{name: "own /proc root", path: "/proc/self/root/srv/w/secret", kill: true},
		{name: "missing file", path: "/srv/w/missing", kill: true},
		{name: "new file", path: "/srv/w/new", kill: true},
		{name: "link out of the folder", path: "/srv/w/out", kill: true},
		{name: "directory entered through a link", cwd: "/srv/lnk", path: "secret", kill: true},
		{name: "descriptor", dirfd: "/srv/w", path: "secret", kill: true},
		{name: "descriptor of a link", dirfd: "/srv/lnk", path: "secret", kill: true},
		{name: "13 deep", cwd: deep13, path: "f", kill: true},
		{name: "20 deep", cwd: deep20, path: "f", kill: true},
		{name: "dot dot from 13 deep", cwd: deep13, path: strings.Repeat("../", 13) + "secret", kill: true},
		{name: "link to the folder", path: "/srv/lnk/secret", reached: secret},
		{name: "link to the file", path: "/srv/lfile", reached: secret},
		{name: "link from 13 deep", cwd: out, path: "back/secret", reached: secret},
		{name: "13 deep elsewhere", cwd: out, path: "f"},
		{name: "folder with the same start", path: "/srv/wx/secret"},
		{name: "another folder", cwd: "/srv/other", path: "secret"},
		{name: "the folder itself", path: "/srv/w"},
		{name: "file", path: file, kill: true},
		{name: "file, relative", cwd: "/srv/f", path: "secret", kill: true},
		{name: "longer name", path: "/srv/f/secret.bak", kill: true},
		{name: "file by a link", path: "/srv/lsecret", reached: file},
		{name: "another file", path: "/srv/f/other"},
	}
}

// opens runs every case at once under the watched policies, checks which
// processes die and what the log says, and returns the description of each
// entry by the name of its case.
func (h *killLab) opens(t *testing.T, cases []openCase, action string, full bool) map[string]string {
	t.Helper()
	h.clearLog(t)
	procs := make([]*labProc, len(cases))
	for i, c := range cases {
		op := "open"
		if c.name == "new file" {
			op = "create"
		}
		procs[i] = h.helper(t, op, c.path, c.cwd, c.dirfd)
	}
	for i, p := range procs {
		if !within(20*time.Second, func() bool { return p.lines.Load() > 0 || p.ended() }) {
			t.Fatalf("%s: no open", cases[i].name)
		}
	}
	matched := func(c openCase) bool { return c.kill || full && c.reached != "" }
	// Once this later open is logged, the agent has read the ones above.
	last := h.helper(t, "open", "/srv/w/secret", "", "")
	if !h.logged(t, last.pid(), func(ebpf.EnforcementLogEntry) bool { return true }) {
		t.Fatal("no log entry for the last open")
	}
	within(10*time.Second, func() bool {
		for i, c := range cases {
			if action == "kill" && matched(c) && !procs[i].ended() {
				return false
			}
		}
		return action != "kill" || last.ended()
	})
	time.Sleep(time.Second) // a kill that should not happen has happened by now
	log := h.log(t)
	descriptions := map[string]string{}
	var killed []string
	pids := map[uint32]bool{last.pid(): true}
	for i, c := range cases {
		p := procs[i]
		pids[p.pid()] = true
		if p.killed() {
			killed = append(killed, c.name)
		}
		if want := action == "kill" && matched(c); p.killed() != want || !want && p.ended() {
			t.Errorf("%s: killed %v, ended %v, want killed %v", c.name, p.killed(), p.ended(), want)
		}
		var entry *ebpf.EnforcementLogEntry
		for j := range log {
			if log[j].Event.PID == p.pid() && log[j].PolicyID < 3 {
				entry = &log[j]
			}
		}
		switch {
		case entry == nil:
			if matched(c) {
				t.Errorf("%s: no log entry", c.name)
			}
			continue
		case !matched(c) || entry.Action != action || !entry.Success:
			t.Errorf("%s: log entry %s success %v %q: %s", c.name, entry.Action, entry.Success, entry.FailureReason, entry.Event.Description)
		}
		descriptions[c.name] = entry.Event.Description
		if full && c.reached != "" && !(strings.Contains(entry.Event.Description, c.path) &&
			strings.Contains(entry.Event.Description, "[reached "+c.reached+"]")) {
			t.Errorf("%s: the entry does not name both paths: %s", c.name, entry.Event.Description)
		}
	}
	for _, e := range log {
		if e.PolicyID < 3 && !pids[e.Event.PID] {
			t.Errorf("entry for another process: %s %s", e.Event.Comm, e.Event.Description)
		}
	}
	for _, p := range append(procs, last) {
		_ = p.stdin.Close()
		<-p.done
	}
	t.Logf("killed: %s", strings.Join(killed, "; "))
	return descriptions
}

// slowDisk puts the programs of the slow image at their real paths, on a disk
// that answers each read after delay milliseconds.
func slowDisk(t *testing.T, image string, delay int) {
	t.Helper()
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput() //nolint:gosec // G204: fixed lab commands
		if err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	undo := func(args ...string) {
		t.Cleanup(func() { _ = exec.Command(args[0], args[1:]...).Run() }) //nolint:gosec // G204: fixed lab commands
	}
	info, err := os.Stat(image)
	if err != nil {
		t.Fatal(err)
	}
	loop := run("/bin/busybox", "losetup", "-f")
	run("/bin/busybox", "losetup", loop, image)
	undo("/bin/busybox", "losetup", "-d", loop)
	run("dmsetup", "create", "wafio-slow", "--noudevsync", "--noudevrules", "--table",
		fmt.Sprintf("0 %d delay %s 0 %d %s 0 0", info.Size()/512, loop, delay, loop))
	undo("dmsetup", "remove", "--noudevsync", "wafio-slow")
	run("dmsetup", "mknodes", "wafio-slow") // the lab has no udev
	mount := func(on string, args ...string) {
		t.Helper()
		if err := os.MkdirAll(on, 0o755); err != nil {
			t.Fatal(err)
		}
		run(append(append([]string{"mount"}, args...), on)...)
		undo("/bin/busybox", "umount", "-l", on)
	}
	mount("/slow", "-t", "ext4", "/dev/mapper/wafio-slow")
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/usr/local/bin", "/usr/local/qcloud"} {
		mount(dir, "-o", "bind", "/slow"+dir)
	}
}

func dropCaches(t *testing.T) {
	t.Helper()
	unix.Sync()
	if err := os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0); err != nil {
		t.Fatal(err)
	}
}

// unitCgroupFD makes the cgroup of the WAF agent's service.
func unitCgroupFD(t *testing.T) int {
	t.Helper()
	if err := os.MkdirAll(labServiceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(labServiceDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = unix.Close(fd)
		within(time.Second, func() bool { return os.Remove(labServiceDir) == nil })
	})
	return fd
}

// goOn requires that every process is alive and keeps opening.
func goOn(t *testing.T, procs map[string]*labProc) {
	t.Helper()
	from := map[string]int32{}
	for name, p := range procs {
		from[name] = p.lines.Load()
	}
	within(30*time.Second, func() bool {
		for name, p := range procs {
			if !p.ended() && p.lines.Load() < from[name]+5 {
				return false
			}
		}
		return true
	})
	for name, p := range procs {
		if p.ended() {
			t.Errorf("%s: ended with %v", name, p.cmd.ProcessState)
		} else if n := p.lines.Load() - from[name]; n < 5 {
			t.Errorf("%s: %d opens in 30 s", name, n)
		}
	}
}

// lookAlikes requires that processes which only resemble a protected one die.
func (h *killLab) lookAlikes(t *testing.T) {
	t.Helper()
	preloaded := func() *exec.Cmd {
		cmd := program("/usr/sbin/sshd", execLoop, 0)
		cmd.Env = append(os.Environ(), "LD_PRELOAD=/nonexistent.so")
		return cmd
	}
	mounted := func(op string) *exec.Cmd {
		cmd := exec.Command(os.Args[0]) //nolint:gosec // G204: this test binary
		cmd.Env = append(os.Environ(), "TZ=UTC", labHelperEnv+"="+op+" "+labCloudAgent)
		cmd.Stderr = os.Stderr
		return cmd
	}
	procs := map[string]*labProc{}
	for name, cmd := range map[string]*exec.Cmd{
		"cloud agent of a user":          program(labCloudAgent, standInLoop, labUser),
		"copy of the cloud agent":        program("/srv/YDService", standInLoop, 0),
		"cloud agent that runs a shell":  program(labCloudAgent, "exec /srv/shell --norc --noprofile -c '"+standInLoop+"'", 0),
		"another file over its path":     mounted("over"),
		"cloud agent in its own mounts":  mounted("apart"),
		"sshd of a user":                 program("/usr/sbin/sshd", standInLoop, labUser),
		"sshd started as sshd":           program("/usr/sbin/sshd", standInLoop, labLogin),
		"sshd-auth started as sshd":      program("/usr/sbin/sshd-auth", standInLoop, labLogin),
		"WAF agent outside its unit":     program("/usr/local/bin/wafio-waf-agent", standInLoop, labUser),
		"copy named sshd":                program("/srv/sshd", standInLoop, 0),
		"sshd, LD_PRELOAD, exec loop":    preloaded(),
		"sshd, LD_PRELOAD, exec loop, 2": preloaded(),
		"sshd, LD_PRELOAD, exec loop, 3": preloaded(),
	} {
		procs[name] = h.start(t, cmd)
	}
	for name, p := range procs {
		if !within(20*time.Second, p.ended) || !p.killed() {
			t.Errorf("%s: not killed", name)
		}
	}
}

// fanotify requires that another process's open of the watched file kills that
// process and not the listener, which the kernel opens the file for.
func (h *killLab) fanotify(t *testing.T, listener *labProc) {
	t.Helper()
	if !within(20*time.Second, func() bool { return listener.lines.Load() > 0 }) {
		t.Fatal("no listener")
	}
	seen := listener.lines.Load()
	opener := h.helper(t, "open", "/etc/lab/watched", "", "")
	if !within(20*time.Second, opener.ended) || !opener.killed() {
		t.Error("the opener of the watched file was not killed")
	}
	if !h.logged(t, listener.pid(), func(e ebpf.EnforcementLogEntry) bool {
		return e.Action == "alert" && strings.Contains(e.Event.Description, "[opened by the kernel")
	}) {
		t.Error("no alert for the file the kernel opened for the listener")
	}
	time.Sleep(time.Second)
	if listener.ended() || listener.lines.Load() <= seen {
		t.Errorf("listener: ended %v, %d events", listener.ended(), listener.lines.Load()-seen)
	}
}

// newKillLab makes the host of an agent test: an interface for the agent, a
// control plane for its policies and the command line that starts it.
func newKillLab(t *testing.T, bin string) *killLab {
	t.Helper()
	l := recoveryScenario(t)
	l.add(1500)
	_ = time.Now().String() // read /etc/localtime now, not under a policy that kills for it

	for _, dir := range []string{"/etc/lab", "/srv", "/run", "/usr/local"} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Protected programs count only where root alone can write.
	for _, dir := range []string{"/", "/usr", "/usr/local"} {
		if err := errors.Join(os.Chown(dir, 0, 0), os.Chmod(dir, 0o755)); err != nil { //nolint:gosec // G302: as on a host
			t.Fatal(err)
		}
	}
	for path, data := range map[string]string{
		"/etc/hosts":  "127.0.0.1 localhost\n",
		"/etc/passwd": fmt.Sprintf("root:x:0:0::/:/bin/sh\nsshd:x:%d:65534::/:/bin/false\n", labLogin),
	} {
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil { //nolint:gosec // G306: lab files
			t.Fatal(err)
		}
	}

	dir := t.TempDir()
	cfg := agent.HostConfig{}
	h := &killLab{t: t, bin: bin, dir: dir, plane: &policyPlane{
		change: make(chan struct{}, 1), drop: make(chan struct{}), acks: make(chan *agentv1.CommandAck, 100)}}
	serveControlPlane(t, dir, &cfg, h.plane)
	// By name, as on a host: the agent then reads /etc/hosts when it connects.
	cfg.GRPCServer = strings.Replace(cfg.GRPCServer, "127.0.0.1", "localhost", 1)
	bpf := os.Getenv("WAFIO_TEST_BPF_DIR")
	h.args = []string{
		"--ebpf=true", "--interface", l.name, "--pin-path", l.cfg.PinPath,
		"--xdp-obj", l.cfg.XDPObjectPath, "--tc-obj", l.cfg.TCObjectPath,
		"--trace=true", "--trace-obj", filepath.Join(bpf, "wafio_trace.o"),
		"--grpc-server", cfg.GRPCServer, "--grpc-client-cert", cfg.GRPCClientCert,
		"--grpc-client-key", cfg.GRPCClientKey, "--grpc-ca-cert", cfg.GRPCCACert,
		"--agent-name", "lab", "--listen", labAPI, "--local-api-token-file", filepath.Join(dir, "token"),
	}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		data, _ := os.ReadFile(filepath.Join(dir, "agent.log"))
		lines := strings.Split(string(data), "\n")
		t.Logf("end of the agent log:\n%s", strings.Join(lines[max(len(lines)-40, 0):], "\n"))
	})
	return h
}

// The agent program, with trace policies from its control plane, kills what the
// policies name and never what it protects.
func TestVMScenarioAgentKills(t *testing.T) {
	bin, slow := os.Getenv("WAFIO_TEST_AGENT"), os.Getenv("WAFIO_TEST_SLOW_IMAGE")
	if bin == "" || slow == "" {
		t.Skip("set WAFIO_TEST_AGENT and WAFIO_TEST_SLOW_IMAGE in the kernel lab")
	}
	h := newKillLab(t, bin)
	slowDisk(t, slow, 700)
	cases := openTree(t)
	shell, err := os.ReadFile("/slow/usr/sbin/sshd")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"/etc/lab/x": nil, "/etc/lab/watched": nil, "/usr/sbin/sshd-auth": shell,
		"/srv/sshd": shell, "/srv/YDService": shell, "/srv/shell": shell}
	for path, data := range files {
		if err := os.WriteFile(path, data, 0o755); err != nil { //nolint:gosec // G306: lab files
			t.Fatal(err)
		}
	}
	// A process of an account that may run a program but not read it keeps its
	// /proc files with root, as OpenSSH's process before a login does after its
	// change of user: the agent, without CAP_DAC_OVERRIDE, can then read the
	// environment of that stand-in.
	if err := os.Chmod("/usr/sbin/sshd", 0o711); err != nil { //nolint:gosec // G302: a lab copy of bash
		t.Fatal(err)
	}
	unit := unitCgroupFD(t)

	id := h.plane.set(t, false, watched("kill", "standard")...)
	h.startAgent(t)
	h.plane.wait(t, id)
	var status ebpf.TraceStatus
	if err := json.Unmarshal(h.api(t, http.MethodGet, "/api/ebpf/trace/status"), &status); err != nil || !status.Running {
		t.Fatalf("tracing is not running: %v %+v", err, status)
	}
	t.Logf("probes %d, missing %v", status.Probes, status.MissingProbes)

	unrelated := openPolicy(3, "/srv/unrelated/", "kill", "full")
	apply := func(t *testing.T, ownEvents bool, policies ...ebpf.EnforcementPolicy) string {
		t.Helper()
		id := h.plane.set(t, ownEvents, policies...)
		h.plane.wait(t, id)
		return id
	}
	t.Run("standard", func(t *testing.T) { h.opens(t, cases, "kill", false) })
	t.Run("standard beside full", func(t *testing.T) {
		apply(t, false, append(watched("kill", "standard"), unrelated)...)
		h.opens(t, cases, "kill", false)
	})
	t.Run("full and simulate", func(t *testing.T) {
		apply(t, false, watched("kill", "full")...)
		killed := h.opens(t, cases, "kill", true)
		apply(t, false, watched("simulate", "full")...)
		simulated := h.opens(t, cases, "simulate", true)
		for _, c := range cases {
			if c.reached != "" && killed[c.name] != simulated[c.name] {
				t.Errorf("%s: kill logged %q, simulate %q", c.name, killed[c.name], simulated[c.name])
			}
		}
	})

	// Everything under /etc dies, apart from what is protected.
	broad := append(watched("kill", "standard"), openPolicy(3, "/etc/", "kill", "full"))
	standIns := map[string]*labProc{}
	forked := map[string]*labProc{} // the opens are a child's: the refusal is under its PID
	var listener *labProc
	refused := func(t *testing.T) {
		t.Helper()
		for name, p := range standIns {
			if !h.logged(t, p.pid(), func(e ebpf.EnforcementLogEntry) bool {
				return !e.Success && strings.Contains(e.FailureReason, "protected")
			}) {
				t.Errorf("%s: no refused kill in the log", name)
			}
		}
	}
	t.Run("protected", func(t *testing.T) {
		id = apply(t, true, broad...)
		dropCaches(t)
		waf := program("/usr/local/bin/wafio-waf-agent", standInLoop, labUser)
		waf.SysProcAttr.UseCgroupFD, waf.SysProcAttr.CgroupFD = true, unit
		started := time.Now()
		for name, cmd := range map[string]*exec.Cmd{
			"sshd":        program("/usr/sbin/sshd", standInLoop, 0),
			"dockerd":     program("/usr/bin/dockerd", standInLoop, 0),
			"WAF agent":   waf,
			"cloud agent": program(labCloudAgent, standInLoop, 0),
		} {
			standIns[name] = h.start(t, cmd)
		}
		login := program("/usr/sbin/sshd", os.Args[0]+"; :", 0)
		login.Env = append(os.Environ(), "TZ=UTC", labHelperEnv+"=login /usr/sbin/sshd")
		forked["sshd before the login"] = h.start(t, login)
		forked["child of the cloud agent"] = h.start(t, program(labCloudAgent, "( "+standInLoop+" ); :", 0))
		first := map[string]time.Duration{}
		within(90*time.Second, func() bool {
			for name, p := range standIns {
				if _, ok := first[name]; !ok && (p.lines.Load() > 0 || p.ended()) {
					first[name] = time.Since(started).Round(10 * time.Millisecond)
				}
			}
			return len(first) == len(standIns)
		})
		t.Logf("first open after %v", first)
		for name := range standIns {
			if first[name] < 700*time.Millisecond {
				t.Errorf("%s: loaded in %v, the disk was not slow", name, first[name])
			}
		}
		listener = h.helper(t, "fanotify", "/etc/lab/watched", "", "")
		h.fanotify(t, listener)
		h.lookAlikes(t)
		for range 3 { // the kill checks read the programs from the slow disk again
			dropCaches(t)
			time.Sleep(time.Second)
		}
		goOn(t, standIns)
		goOn(t, forked)
		refused(t)
		if !h.logged(t, standIns["cloud agent"].pid(), func(e ebpf.EnforcementLogEntry) bool { return e.Event.ExeVerified }) {
			t.Error("cloud agent: no event with exe_verified")
		}

		// A changed /etc/hosts is read again when the agent reconnects.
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
	})
	t.Run("restart", func(t *testing.T) {
		if listener == nil {
			t.Fatal("no processes from before")
		}
		h.stopAgent(t)
		h.plane.drain()
		// An update of the provider replaces the file under its running agent.
		err := os.WriteFile(labCloudAgent+".new", shell, 0o755) //nolint:gosec // G306: a program
		if err := errors.Join(err, os.Rename(labCloudAgent+".new", labCloudAgent)); err != nil {
			t.Fatal(err)
		}
		dropCaches(t)
		h.startAgent(t)
		h.plane.wait(t, id)
		goOn(t, standIns)
		goOn(t, forked)
		refused(t)
		h.fanotify(t, listener)
		h.lookAlikes(t)
		h.opens(t, cases, "kill", false)
		goOn(t, standIns)
		if h.agent.ended() {
			t.Errorf("the agent ended with %v", h.agent.cmd.ProcessState)
		}
	})
	maps.Copy(standIns, forked)
	for name, p := range standIns {
		_ = p.stdin.Close() // a live stand-in ends by itself
		if !within(10*time.Second, p.ended) || !p.cmd.ProcessState.Success() {
			t.Errorf("%s: %v", name, p.cmd.ProcessState)
		}
	}
	h.stopAgent(t)
}
