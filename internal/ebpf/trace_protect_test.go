package ebpf

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// NewProtectedProcessSet merges DefaultProtectedProcessNames with the extra
// names and exact executable paths. Invalid entries (blank, a name containing
// '/', a relative or non-canonical exe path) are ignored.
func NewProtectedProcessSet(extraNames, exePaths []string) *ProtectedProcessSet {
	return NewProtectedProcessSetFromConfig(ProtectedProcessConfig{Names: extraNames, ExePaths: exePaths})
}

// ── Broad Kill policy validation ───────────────────────────────────────────

func TestBroadKillPolicyRequiresAcknowledgement(t *testing.T) {
	broad := []EnforcementPolicy{
		{Name: "no criteria", Action: "kill"},
		{Name: "event only", Action: "kill", EventTypes: []string{"memfd_create"}},
		{Name: "event+severity", Action: "KILL", EventTypes: []string{"connect"}, MinSeverity: "high"},
		{Name: "blank narrowing", Action: "kill", MatchComm: "  ", MatchFilename: " ", MatchDestPort: ""},
		// Present but weak criteria still match most of the host.
		{Name: "short comm", Action: "kill", MatchComm: "nc"},
		{Name: "root uid", Action: "kill", MatchUID: uidPtr(0)},
		{Name: "root path", Action: "kill", MatchFilename: "/"},
		{Name: "system dir", Action: "kill", MatchFilename: "/usr/"},
	}
	for _, p := range broad {
		if err := ValidateEnforcementPolicy(p); err == nil {
			t.Errorf("%s: broad kill policy accepted without acknowledgement", p.Name)
		}
		p.KillAcknowledged = true
		if err := ValidateEnforcementPolicy(p); err != nil {
			t.Errorf("%s: acknowledged broad kill rejected: %v", p.Name, err)
		}
	}

	narrowed := []EnforcementPolicy{
		{Name: "comm", Action: "kill", MatchComm: "ncat"},
		{Name: "filename", Action: "kill", MatchFilename: "/dev/shm/"},
		{Name: "uid", Action: "kill", MatchUID: uidPtr(1000)},
		{Name: "port", Action: "kill", EventTypes: []string{"connect"}, MatchDestPort: "4444"},
		{Name: "ip", Action: "kill", MatchDestIP: "192.0.2.1"},
	}
	for _, p := range narrowed {
		if err := ValidateEnforcementPolicy(p); err != nil {
			t.Errorf("%s: narrowed kill rejected: %v", p.Name, err)
		}
	}

	for _, action := range []string{"monitor", "alert", "simulate", ""} {
		if err := ValidateEnforcementPolicy(EnforcementPolicy{Name: "broad " + action, Action: action}); err != nil {
			t.Errorf("non-kill action %q needs no acknowledgement: %v", action, err)
		}
	}
}

func TestDowngradeUnacknowledgedBroadKill(t *testing.T) {
	p := EnforcementPolicy{Name: "broad", Action: "kill", EventTypes: []string{"execve"}}
	if !DowngradeUnacknowledgedBroadKill(&p) || p.Action != "alert" {
		t.Fatalf("broad unacknowledged kill not downgraded: %+v", p)
	}
	if err := ValidateEnforcementPolicy(p); err != nil {
		t.Fatalf("downgraded policy must validate: %v", err)
	}
	for _, keep := range []EnforcementPolicy{
		{Name: "acked", Action: "kill", KillAcknowledged: true},
		{Name: "narrow", Action: "kill", MatchComm: "ncat"},
		{Name: "alert", Action: "alert"},
	} {
		orig := keep.Action
		if DowngradeUnacknowledgedBroadKill(&keep) || keep.Action != orig {
			t.Errorf("%s: must be left unchanged, got %+v", keep.Name, keep)
		}
	}
}

// The authoritative snapshot path must apply the same rule as single CRUD.
func TestReplacePoliciesRejectsUnacknowledgedBroadKill(t *testing.T) {
	pe := NewPolicyEngine()
	err := pe.ReplacePolicies([]EnforcementPolicy{{ID: 5, Name: "broad", Enabled: true, Action: "kill", EventTypes: []string{"execve"}}})
	if err == nil {
		t.Fatal("snapshot with unacknowledged broad kill accepted")
	}
	if len(pe.ListPolicies()) != 0 {
		t.Fatal("rejected snapshot was partially applied")
	}
}

// ── Protected-process set ──────────────────────────────────────────────────

// hostRoot is a verified host binary running as root, the identity of a real
// system daemon.
func hostRoot(exe, comm string) procIdentity {
	return procIdentity{exe: exe, comm: comm, hostExe: triYes, hostMntNS: triYes, rootUIDs: triYes}
}

func TestProtectedSetMatchIdentity(t *testing.T) {
	s := NewProtectedProcessSet([]string{"my-daemon", "bad/name", " "}, []string{"/opt/acme/bin/agentd", "relative/exe"})
	with := func(id procIdentity, f func(*procIdentity)) procIdentity { f(&id); return id }
	// The WAF agent runs as a service account, so it is never root.
	const wafExe, wafUnit = "/usr/local/bin/wafio-waf-agent", "/system.slice/wafio-waf-agent.service"
	const wafBundleExe = "/opt/wafio/wafio-waf-agent" // where the WAF agent bundle installer puts it
	// systemd-networkd runs as its own user, in its own unit, from /usr/lib/systemd or /lib/systemd.
	const netExe, netLibExe, netUnit = "/usr/lib/systemd/systemd-networkd", "/lib/systemd/systemd-networkd", "/system.slice/systemd-networkd.service"
	networkd := func(exe, cgroup string) procIdentity {
		return with(hostRoot(exe, "systemd-network"), func(i *procIdentity) { i.rootUIDs = triNo; i.cgroup = cgroup })
	}
	waf := func(exe, cgroup string) procIdentity {
		// The shipped unit gives the agent its own mount namespace.
		return with(hostRoot(exe, "wafio-waf-agent"), func(i *procIdentity) { i.rootUIDs = triNo; i.hostMntNS = triNo; i.cgroup = cgroup })
	}
	for _, tc := range []struct {
		name string
		id   procIdentity
		want bool
	}{
		{"sshd", hostRoot("/usr/sbin/sshd", "sshd"), true},
		{"systemd", hostRoot("/usr/lib/systemd/systemd", "systemd"), true},
		{"journald", hostRoot("/usr/lib/systemd/systemd-journald", "systemd-journal"), true},
		{"containerd", hostRoot("/usr/bin/containerd", "containerd"), true},
		{"kubelet", hostRoot("/usr/local/bin/kubelet", "kubelet"), true},
		{"extra name", hostRoot("/usr/bin/my-daemon", "my-daemon"), true},
		{"configured exe", hostRoot("/opt/acme/bin/agentd", "agentd"), true},
		// Binary replaced by an upgrade: its inode is gone, the mount namespace decides.
		{"deleted host ns", hostRoot("/usr/sbin/sshd (deleted)", "sshd"), true},
		{"deleted other ns", with(hostRoot("/usr/sbin/sshd (deleted)", "sshd"), func(i *procIdentity) { i.hostMntNS = triNo }), false},
		{"deleted ns unknown", with(hostRoot("/usr/sbin/sshd (deleted)", "sshd"), func(i *procIdentity) { i.hostMntNS = triUnknown }), false},
		// The namespace is not identity either: the replaced image must be a file only root can write, on the filesystem of its directory.
		{"deleted image not the host's", with(hostRoot("/usr/sbin/sshd (deleted)", "sshd"), func(i *procIdentity) { i.hostExe = triNo }), false},
		{"deleted image unverified", with(hostRoot("/usr/sbin/sshd (deleted)", "sshd"), func(i *procIdentity) { i.hostExe = triUnknown }), false},
		{"deleted configured exe not the host's", with(hostRoot("/opt/acme/bin/agentd (deleted)", "agentd"), func(i *procIdentity) { i.hostExe = triNo }), false},
		// Container image (or any other file) at a protected path: not the host binary.
		{"container sshd", with(hostRoot("/usr/sbin/sshd", "sshd"), func(i *procIdentity) { i.hostExe = triNo; i.hostMntNS = triNo }), false},
		{"host binary unverified", with(hostRoot("/usr/sbin/sshd", "sshd"), func(i *procIdentity) { i.hostExe = triUnknown }), false},
		// Genuine binary started by an unprivileged user, or with an injected library.
		{"non-root sshd", with(hostRoot("/usr/sbin/sshd", "sshd"), func(i *procIdentity) { i.rootUIDs = triNo }), false},
		{"sshd before the login", with(hostRoot("/usr/sbin/sshd", "sshd"), func(i *procIdentity) { i.rootUIDs = triNo; i.loginUIDs = triYes }), true},
		{"uid unknown", with(hostRoot("/usr/sbin/sshd", "sshd"), func(i *procIdentity) { i.rootUIDs = triUnknown }), false},
		{"preloaded sshd", with(hostRoot("/usr/sbin/sshd", "sshd"), func(i *procIdentity) { i.preload = true }), false},
		{"preloaded configured exe", with(hostRoot("/opt/acme/bin/agentd", "agentd"), func(i *procIdentity) { i.preload = true }), false},
		// A configured exact path may run as a service user.
		{"configured exe non-root", with(hostRoot("/opt/acme/bin/agentd", "agentd"), func(i *procIdentity) { i.rootUIDs = triNo }), true},
		// A protected NAME outside a system directory is not trusted.
		{"tmp sshd", hostRoot("/tmp/sshd", "sshd"), false},
		{"cache dockerd", hostRoot("/home/user/.cache/dockerd", "dockerd"), false},
		// comm is attacker-settable: ignored whenever the exe is known.
		{"python as sshd", hostRoot("/usr/bin/python3", "sshd"), false},
		{"bash", hostRoot("/usr/bin/bash", "bash"), false},
		// exe unknown (unreadable link): comm is accepted only for a kernel
		// thread in the host mount namespace. A zombie leader whose threads
		// renamed themselves (prctl) has no exe and no ns/mnt either, and must
		// never be protected by its chosen name.
		{"comm sshd kernel thread", procIdentity{comm: "sshd", kthread: triYes, hostMntNS: triYes}, true},
		{"comm truncated journald kernel thread", procIdentity{comm: "systemd-journal", kthread: triYes, hostMntNS: triYes}, true},
		{"comm sshd zombie leader", procIdentity{comm: "sshd"}, false},
		{"comm dockerd not a kernel thread", procIdentity{comm: "dockerd", kthread: triNo, hostMntNS: triYes}, false},
		{"comm kernel thread ns unknown", procIdentity{comm: "sshd", kthread: triYes}, false},
		{"comm configured", procIdentity{comm: "agentd"}, false},
		{"comm sshd other ns", procIdentity{comm: "sshd", hostMntNS: triNo}, false},
		{"comm bash", procIdentity{comm: "bash"}, false},
		{"nothing", procIdentity{}, false},
		// The WAF agent counts only inside its own system unit: the path and the
		// inode are not enough, because any local user can run the genuine binary.
		{"waf agent in its unit", waf(wafExe, wafUnit), true},
		{"waf agent deleted image in its unit", waf(wafExe+" (deleted)", wafUnit), true},
		{"waf agent deleted image in a session scope", waf(wafExe+" (deleted)", "/user.slice/user-1000.slice/session-3.scope"), false},
		{"waf agent deleted image cgroup unreadable", waf(wafExe+" (deleted)", ""), false},
		{"waf agent in a session scope", waf(wafExe, "/user.slice/user-1000.slice/session-3.scope"), false},
		{"waf agent in a user unit of the same name", waf(wafExe, "/user.slice/user-1000.slice/user@1000.service/app.slice/wafio-waf-agent.service"), false},
		{"waf agent in a sub-cgroup", waf(wafExe, wafUnit+"/sub"), false},
		{"waf agent cgroup unreadable", waf(wafExe, ""), false},
		{"waf agent preloaded", with(waf(wafExe, wafUnit), func(i *procIdentity) { i.preload = true }), false},
		{"waf agent copy in tmp", waf("/tmp/wafio-waf-agent", wafUnit), false},
		{"bundle waf agent in its unit", waf(wafBundleExe, wafUnit), true},
		{"bundle waf agent deleted image in its unit", waf(wafBundleExe+" (deleted)", wafUnit), true},
		{"bundle waf agent in a session scope", waf(wafBundleExe, "/user.slice/user-1000.slice/session-3.scope"), false},
		{"bundle waf agent cgroup unreadable", waf(wafBundleExe, ""), false},
		{"other binary in /opt/wafio", waf("/opt/wafio/other", wafUnit), false},
		{"waf agent other image", with(waf(wafExe, wafUnit), func(i *procIdentity) { i.hostExe = triNo }), false},
		{"waf agent deleted image not the host's", with(waf(wafExe+" (deleted)", wafUnit), func(i *procIdentity) { i.hostExe = triNo }), false},
		// systemd 255 and later: the helper between PID 1 and the service, as root.
		{"systemd-executor", hostRoot("/usr/lib/systemd/systemd-executor", "systemd-executo"), true},
		{"systemd-executor non-root", with(hostRoot("/usr/lib/systemd/systemd-executor", "systemd-executo"), func(i *procIdentity) { i.rootUIDs = triNo }), false},
		// nginx: the master runs as root, a worker as the configured user.
		{"nginx master", hostRoot("/usr/sbin/nginx", "nginx"), true},
		{"nginx worker", with(hostRoot("/usr/sbin/nginx", "nginx"), func(i *procIdentity) { i.rootUIDs = triNo }), false},
		{"nginx copy in tmp", hostRoot("/tmp/nginx", "nginx"), false},
		{"nginx container image", with(hostRoot("/usr/sbin/nginx", "nginx"), func(i *procIdentity) { i.hostExe = triNo; i.hostMntNS = triNo }), false},
		{"nginx preloaded", with(hostRoot("/usr/sbin/nginx", "nginx"), func(i *procIdentity) { i.preload = true }), false},
		{"python as nginx", hostRoot("/usr/bin/python3", "nginx"), false},
		// systemd-networkd counts only in its own unit, at either install path, as its own user.
		{"networkd in its unit", networkd(netExe, netUnit), true},
		{"networkd in its unit, unmerged /usr", networkd(netLibExe, netUnit), true},
		{"networkd deleted image in its unit", networkd(netExe+" (deleted)", netUnit), true},
		{"networkd in a session scope", networkd(netExe, "/user.slice/user-1000.slice/session-3.scope"), false},
		{"networkd in a user unit of the same name", networkd(netExe, "/user.slice/user-1000.slice/user@1000.service/app.slice/systemd-networkd.service"), false},
		{"networkd in a sub-cgroup", networkd(netExe, netUnit+"/sub"), false},
		{"networkd cgroup unreadable", networkd(netExe, ""), false},
		{"networkd deleted image in a session scope", networkd(netExe+" (deleted)", "/user.slice/user-1000.slice/session-3.scope"), false},
		{"networkd preloaded", with(networkd(netExe, netUnit), func(i *procIdentity) { i.preload = true }), false},
		{"networkd copy in tmp", networkd("/tmp/systemd-networkd", netUnit), false},
		{"networkd other image", with(networkd(netExe, netUnit), func(i *procIdentity) { i.hostExe = triNo }), false},
		{"networkd deleted image not the host's", with(networkd(netExe+" (deleted)", netUnit), func(i *procIdentity) { i.hostExe = triNo }), false},
		{"other systemd binary in its unit", networkd("/usr/lib/systemd/systemd-resolved", netUnit), false},
		// Rejected configuration entries never match.
		{"bad name", hostRoot("/usr/bin/bad/name", "name"), false},
		{"relative exe", hostRoot("relative/exe", "exe"), false},
	} {
		if got, _ := s.matchIdentity(tc.id); got != tc.want {
			t.Errorf("%s: matchIdentity(%+v) = %v, want %v", tc.name, tc.id, got, tc.want)
		}
	}
	var nilSet *ProtectedProcessSet
	if got, _ := nilSet.matchIdentity(hostRoot("/usr/sbin/sshd", "sshd")); got {
		t.Error("nil set protected a process")
	}
}

// fakeProcEntry describes one fake /proc/<pid>.
type fakeProcEntry struct {
	exe, comm string
	uid       string // "0" = root in every Uid field; "" = no status file
	env       string // NUL-separated environ
	mntns     string // ns/mnt link text; "" = none
	hostExe   bool   // the fake host-binary check reports a match
	untrusted string // the fake host-binary check reports this path as writable by others
	start     uint64 // stat starttime ticks; 0 = no stat file (unless kthread)
	kthread   bool   // stat flags carry PF_KTHREAD
	cgroup    string // /proc/<pid>/cgroup content; "" = no file
	ppid      uint32 // PPid line of the status file; 0 = no line
}

// fakeProc builds a /proc-like tree: <pid>/exe symlink (dangling is fine,
// only the link text is read), comm, status, environ, ns/mnt and stat. The
// host-binary check is replaced for the test's duration by a marker file,
// since a symlink in a temp dir cannot stand in for /proc's magic exe link.
func fakeProc(t *testing.T, entries map[uint32]fakeProcEntry) string {
	t.Helper()
	root := t.TempDir()
	write := func(p, data string) {
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for pid, e := range entries {
		dir := filepath.Join(root, strconv.FormatUint(uint64(pid), 10))
		if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if e.exe != "" {
			if err := os.Symlink(e.exe, filepath.Join(dir, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if e.comm != "" {
			write(filepath.Join(dir, "comm"), e.comm+"\n")
		}
		if e.uid != "" {
			ppid := ""
			if e.ppid != 0 {
				ppid = "PPid:\t" + strconv.FormatUint(uint64(e.ppid), 10) + "\n"
			}
			write(filepath.Join(dir, "status"), "Name:\t"+e.comm+"\n"+ppid+"Uid:\t"+e.uid+"\t"+e.uid+"\t"+e.uid+"\t"+e.uid+"\nGid:\t0\t0\t0\t0\n")
		}
		write(filepath.Join(dir, "environ"), e.env)
		if e.cgroup != "" {
			write(filepath.Join(dir, "cgroup"), e.cgroup)
		}
		if e.mntns != "" {
			if err := os.Symlink(e.mntns, filepath.Join(dir, "ns", "mnt")); err != nil {
				t.Fatal(err)
			}
		}
		if e.hostExe {
			write(filepath.Join(dir, "fake_host_exe"), "")
		}
		if e.untrusted != "" {
			write(filepath.Join(dir, "fake_untrusted"), e.untrusted)
		}
		if e.start != 0 || e.kthread {
			var flags uint64
			if e.kthread {
				flags = pfKthread
			}
			write(filepath.Join(dir, "stat"), string(statLineEnv(e.comm, e.start, flags, len(e.env))))
		}
	}
	orig := hostExeCheck
	hostExeCheck = func(_, dir, _ string, _ *exeWalk) (tri, string, os.FileInfo) {
		if path, err := os.ReadFile(filepath.Join(dir, "fake_untrusted")); err == nil {
			return triNo, string(path), nil
		}
		_, err := os.Stat(filepath.Join(dir, "fake_host_exe"))
		return triOf(err == nil), "", nil
	}
	t.Cleanup(func() { hostExeCheck = orig })
	return root
}

const hostNS = "mnt:[4026531840]"

// hostDaemon is a verified root host process in the host mount namespace.
func hostDaemon(exe, comm string, start uint64) fakeProcEntry {
	return fakeProcEntry{exe: exe, comm: comm, uid: "0", mntns: hostNS, hostExe: true, start: start}
}

// A process whose environment the agent may not read stays protected.
func TestUnreadableEnvironmentIsStillProtected(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file of mode 0")
	}
	proc := fakeProc(t, map[uint32]fakeProcEntry{200: hostDaemon("/usr/sbin/sshd", "sshd", 500)})
	if err := os.Chmod(filepath.Join(proc, "200", "environ"), 0); err != nil {
		t.Fatal(err)
	}
	s := NewProtectedProcessSet(nil, nil)
	if ok, _ := s.matchIdentity(s.readProcIdentity(proc, 200, time.Time{})); !ok {
		t.Error("a process whose environment cannot be read is not protected")
	}
}

func TestProtectedPIDReasonGuards(t *testing.T) {
	root := fakeProc(t, map[uint32]fakeProcEntry{
		1:   hostDaemon("/usr/lib/systemd/systemd", "systemd", 1),
		200: hostDaemon("/usr/sbin/sshd", "sshd", 500),
		201: {exe: "/usr/bin/curl", comm: "curl", uid: "0", mntns: hostNS},
		// No exe, host namespace, not a kernel thread: a name alone is not enough.
		202: {comm: "dockerd", mntns: hostNS, start: 502},
		// Container process whose image carries /usr/sbin/sshd.
		203: {exe: "/usr/sbin/sshd", comm: "sshd", uid: "0", mntns: "mnt:[4026532999]"},
		// Genuine host sshd started by an unprivileged user with an injected library.
		204: {exe: "/usr/sbin/sshd", comm: "sshd", uid: "1000", mntns: hostNS, hostExe: true, env: "HOME=/home/u\x00LD_PRELOAD=/tmp/x.so\x00"},
		205: {exe: "/usr/sbin/sshd", comm: "sshd", uid: "0", mntns: hostNS, hostExe: true, env: "LD_PRELOAD=/tmp/x.so\x00"},
		// Kernel-thread-like entry (no exe) with a protected comm in another namespace.
		206: {comm: "sshd", mntns: "mnt:[4026532999]", kthread: true},
		// A real kernel thread named like a daemon, host namespace.
		207: {comm: "sshd", mntns: hostNS, kthread: true},
	})
	s := NewProtectedProcessSet(nil, nil)
	const self = 4242
	for _, pid := range []uint32{0, 1, self, 200, 207} {
		if s.protectedPIDReason(root, pid, self, "") == "" {
			t.Errorf("pid %d not protected", pid)
		}
	}
	for _, pid := range []uint32{201, 202, 203, 204, 205, 206} {
		if reason := s.protectedPIDReason(root, pid, self, "sshd"); reason != "" {
			t.Errorf("pid %d must be killable, refused: %s", pid, reason)
		}
	}
	// Process gone from /proc: nothing to verify and nothing left to kill:
	// the event comm alone never protects (pidfd_open then reports the exit).
	if reason := s.protectedPIDReason(root, 999, self, "sshd"); reason != "" {
		t.Errorf("vanished process protected by its event comm: %s", reason)
	}
	if reason := s.protectedPIDReason(root, 999, self, "curl"); reason != "" {
		t.Errorf("vanished unprotected process refused: %s", reason)
	}
}

// OpenSSH talks to a client that has not logged in under the account sshd: as
// sshd-auth, before 10.0 as sshd-session and before 9.8 as sshd. Killing that
// process ends every login. What runs as the user who logged in is not the daemon.
func TestOpenSSHBeforeTheLoginIsProtected(t *testing.T) {
	as := func(exe, uid string) fakeProcEntry {
		e := hostDaemon(exe, filepath.Base(exe), 500)
		e.uid, e.ppid = uid, 100
		return e
	}
	orphan := as("/usr/sbin/sshd", "986")
	orphan.ppid = 101 // started by a program of the account
	injected := as("/usr/lib/openssh/sshd-auth", "986")
	injected.env = "LD_PRELOAD=/tmp/x.so\x00"
	other := as("/usr/lib/openssh/sshd-auth", "986")
	other.hostExe = false
	proc := fakeProc(t, map[uint32]fakeProcEntry{
		100: as("/usr/lib/openssh/sshd-session", "0"),
		101: as("/usr/bin/python3", "986"),
		200: as("/usr/lib/openssh/sshd-auth", "986"),
		201: as("/usr/lib/openssh/sshd-session", "986"),
		202: as("/usr/sbin/sshd", "986"),
		300: as("/usr/lib/openssh/sshd-session", "1000"),
		301: as("/usr/lib/openssh/sshd-auth", "1000"),
		302: as("/usr/sbin/nginx", "986"),
		303: injected,
		304: other,
		305: orphan,
	})
	// The root parent waits for an AuthorizedKeysCommand as that command's user.
	if err := os.WriteFile(filepath.Join(proc, "100", "status"), []byte("PPid:\t1\nUid:\t0\t997\t0\t997\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := NewProtectedProcessSet(nil, nil)
	protected := func() (pids []uint32) {
		t.Helper()
		found, _, err := s.scanProtectedTGIDs(proc, 4242)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range found {
			pids = append(pids, p.tgid)
		}
		slices.Sort(pids)
		if i := slices.Index(pids, 100); i < 0 {
			t.Error("the root process that reads a user's keys is not protected")
		} else {
			pids = slices.Delete(pids, i, i+1)
		}
		for pid := uint32(200); pid < 306; pid++ {
			if got := s.protectedPIDReason(proc, pid, 4242, "") != ""; got != slices.Contains(pids, pid) {
				t.Errorf("pid %d: a kill finds it protected: %v, the scan: %v", pid, got, !got)
			}
		}
		return pids
	}
	if got := protected(); len(got) != 0 {
		t.Errorf("protected without a list of accounts: %v", got)
	}
	accounts := func(file, lines string) {
		name := filepath.Join(proc, "1", "root", file)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("root:x:0:0:root:/root:/bin/bash\nsshd-old:x:1000:1000::/:/bin/sh\n"+lines), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const sshd = "sshd:x:986:65534:sshd user:/run/sshd:/usr/sbin/nologin\n"
	accounts("etc/passwd", sshd)
	if got := protected(); !slices.Equal(got, []uint32{200, 201, 202}) {
		t.Errorf("protected %v, want the three that run as sshd", got)
	}
	// An image based system lists the account in /usr/lib/passwd only.
	accounts("etc/passwd", "")
	accounts("usr/lib/passwd", sshd)
	if got := protected(); !slices.Equal(got, []uint32{200, 201, 202}) {
		t.Errorf("account in /usr/lib/passwd only: protected %v, want the three that run as sshd", got)
	}
	// /etc/passwd decides when both have it.
	accounts("etc/passwd", "sshd:x:999:65534::/run/sshd:/usr/sbin/nologin\n")
	if got := protected(); len(got) != 0 {
		t.Errorf("protected %v by the account of /usr/lib/passwd, though /etc/passwd has another", got)
	}
}

// OpenSSH reads a user's key files and waits for an AuthorizedKeysCommand with
// the effective UID of another account. Its root process stays protected then.
func TestOpenSSHWorkingAsAnotherUserStaysProtected(t *testing.T) {
	uids := map[uint32]struct{ exe, uid string }{
		200: {"/usr/lib/openssh/sshd-session", "0\t997\t0\t997"},
		201: {"/usr/sbin/sshd", "0\t1000\t0\t1000"},
		202: {"/usr/sbin/sshd", "1000\t0\t0\t0"},       // the real UID of a user
		203: {"/usr/sbin/sshd", "0\t1000\t1000\t1000"}, // cannot be root again
		204: {"/usr/sbin/nginx", "0\t997\t0\t997"},     // not OpenSSH
	}
	entries := map[uint32]fakeProcEntry{}
	for pid, p := range uids {
		entries[pid] = hostDaemon(p.exe, filepath.Base(p.exe), 500)
	}
	proc := fakeProc(t, entries)
	for pid, p := range uids {
		status := filepath.Join(proc, strconv.FormatUint(uint64(pid), 10), "status")
		if err := os.WriteFile(status, []byte("PPid:\t1\nUid:\t"+p.uid+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := NewProtectedProcessSet(nil, nil)
	found, _, err := s.scanProtectedTGIDs(proc, 4242)
	if err != nil {
		t.Fatal(err)
	}
	var pids []uint32
	for _, p := range found {
		pids = append(pids, p.tgid)
	}
	slices.Sort(pids)
	if !slices.Equal(pids, []uint32{200, 201}) {
		t.Errorf("protected %v, want the two OpenSSH programs that can be root again", pids)
	}
	for pid := range uids {
		if got := s.protectedPIDReason(proc, pid, 4242, "") != ""; got != slices.Contains(pids, pid) {
			t.Errorf("pid %d: a kill finds it protected: %v, the scan: %v", pid, got, !got)
		}
	}
}

// A real sshd-auth leaves its environment readable unless fs.suid_dumpable is 1,
// so an environment that is denied counts for the login account only with that
// setting and under an OpenSSH program that is root and reads clean.
func TestDeniedEnvironmentOfTheLoginAccount(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file of mode 0")
	}
	session := hostDaemon("/usr/lib/openssh/sshd-session", "sshd-session", 400)
	asAccount, preloaded, copied := session, session, session
	asAccount.uid = "986"
	preloaded.env = "LD_PRELOAD=/tmp/x.so\x00"
	copied.hostExe = false
	for _, tc := range []struct {
		name         string
		setting      string // fs.suid_dumpable; "" = no file
		parent       fakeProcEntry
		parentDenied bool
		want         bool
	}{
		{"setting 1, parent is sshd-session as root", "1\n", session, false, true},
		{"setting 1, parent runs as the account", "1\n", asAccount, false, false},
		{"setting 2, parent is sshd-session as root", "2\n", session, false, false},
		{"setting 2, parent runs as the account", "2\n", asAccount, false, false},
		{"setting 0", "0\n", session, false, false},
		{"setting cannot be read", "", session, false, false},
		{"parent is another daemon", "1\n", hostDaemon("/usr/lib/systemd/systemd", "systemd", 400), false, false},
		{"parent is a shell", "1\n", hostDaemon("/usr/bin/bash", "bash", 400), false, false},
		{"parent is preloaded", "1\n", preloaded, false, false},
		{"parent is not the host binary", "1\n", copied, false, false},
		{"parent's environment is denied too", "1\n", session, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			child := hostDaemon("/usr/lib/openssh/sshd-auth", "sshd-auth", 500)
			child.uid, child.ppid = "986", 100
			proc := fakeProc(t, map[uint32]fakeProcEntry{100: tc.parent, 200: child})
			write := func(name, data string) {
				name = filepath.Join(proc, name)
				if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write("1/root/etc/passwd", "sshd:x:986:65534::/run/sshd:/usr/sbin/nologin\n")
			if tc.setting != "" {
				write("sys/fs/suid_dumpable", tc.setting)
			}
			denied := []string{"200"}
			if tc.parentDenied {
				denied = append(denied, "100")
			}
			for _, pid := range denied {
				if err := os.Chmod(filepath.Join(proc, pid, "environ"), 0); err != nil {
					t.Fatal(err)
				}
			}
			s := NewProtectedProcessSet(nil, nil)
			found, _, err := s.scanProtectedTGIDs(proc, 4242)
			if err != nil {
				t.Fatal(err)
			}
			inSet := slices.ContainsFunc(found, func(p protectedTGID) bool { return p.tgid == 200 })
			atKill := s.protectedPIDReason(proc, 200, 4242, "") != ""
			if inSet != tc.want || atKill != tc.want {
				t.Errorf("protected: by the scan %t, at a kill %t, want %t", inSet, atKill, tc.want)
			}
		})
	}
}

// A process that runs another program while it is read is judged by the new one,
// not by a mix of both, and one that never stops doing so ends the reads.
func TestIdentityOfAProcessThatRunsAnotherProgramMeanwhile(t *testing.T) {
	const from, to, foreign = "/opt/svc/launcher", "/opt/svc/daemon", "/opt/svc/tool"
	s := NewProtectedProcessSet(nil, []string{from, to})
	for _, tc := range []struct {
		name  string
		execs []string // what it runs after each check
		want  string
		reads int
	}{
		{"none", nil, "protected executable " + from, 1},
		{"a protected one", []string{to}, "protected executable " + to, 2},
		{"a foreign one", []string{foreign}, "", 1},
		{"one after the other", []string{to, from, to, from, to}, "", identityReads},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := fakeProc(t, map[uint32]fakeProcEntry{
				1:   hostDaemon("/usr/lib/systemd/systemd", "systemd", 1),
				300: hostDaemon(from, "launcher", 500),
			})
			reads, execs := 0, tc.execs
			hostExeCheck = func(_, dir, link string, _ *exeWalk) (tri, string, os.FileInfo) {
				reads++
				exe := filepath.Join(dir, "exe")
				if len(execs) > 0 {
					if err := errors.Join(os.Remove(exe), os.Symlink(execs[0], exe)); err != nil {
						t.Fatal(err)
					}
					execs = execs[1:]
				}
				now, err := os.Readlink(exe)
				return triOf(err == nil && now == link), "", nil
			}
			if got := s.protectedPIDReason(root, 300, 1, ""); got != tc.want || reads != tc.reads {
				t.Errorf("%q after %d reads, want %q after %d", got, reads, tc.want, tc.reads)
			}
		})
	}
}

// A program that the kernel is still loading has run nothing and has no
// environment to read: the check says so at once. A refresh reads it again until
// its wait ends.
func TestIdentityOfAProgramStillBeingLoaded(t *testing.T) {
	const exe = "/opt/svc/daemon"
	s := NewProtectedProcessSet(nil, []string{exe})
	root := fakeProc(t, map[uint32]fakeProcEntry{
		1:   hostDaemon("/usr/lib/systemd/systemd", "systemd", 1),
		300: hostDaemon(exe, "daemon", 500),
	})
	loaded := stillLoading(t, root, 300, "A=1\x00")
	if got := s.protectedPIDReason(root, 300, 1, ""); got != reasonLoading {
		t.Errorf("%q while it is loaded, want %q", got, reasonLoading)
	}
	reads := 0
	hostExeCheck = func(_, _, _ string, _ *exeWalk) (tri, string, os.FileInfo) {
		if reads++; reads == 8 {
			loaded()
		}
		return triYes, "", nil
	}
	if ok, _ := s.matchIdentity(s.readProcIdentity(root, 300, time.Now().Add(identityLoadWait))); !ok || reads < 8 {
		t.Errorf("protected %t after %d reads, want it once loaded", ok, reads)
	}
}

// stillLoading turns the fake process into one whose program the kernel is
// loading: no environment and no start of the code yet. loaded ends the load.
func stillLoading(t *testing.T, root string, pid uint32, env string) (loaded func()) {
	t.Helper()
	dir := procDir(root, pid)
	// A check that runs meanwhile reads a file whole, the old one or the new.
	write := func(name, data string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path+".new", []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	stat := string(statLineEnv("daemon", 500, 0, len(env)))
	fields := strings.Fields(stat)
	fields[25] = "0"
	write("environ", "")
	write("stat", strings.Join(fields, " "))
	return func() {
		write("environ", env)
		write("stat", stat)
	}
}

func TestScanProtectedTGIDs(t *testing.T) {
	const self = 300
	root := fakeProc(t, map[uint32]fakeProcEntry{
		1:    hostDaemon("/usr/lib/systemd/systemd", "systemd", 1), // kernel guards pid 1 already
		100:  hostDaemon("/usr/sbin/sshd", "sshd", 1100),
		101:  {exe: "/tmp/sshd", comm: "sshd", uid: "0", mntns: hostNS, start: 1101},
		102:  {comm: "containerd", mntns: hostNS, start: 1102},          // no exe: never in the kernel set
		107:  {comm: "sshd", mntns: hostNS, kthread: true, start: 1107}, // kernel thread: cannot be signalled anyway
		103:  {exe: "/usr/bin/python3", comm: "sshd", uid: "0", mntns: hostNS, start: 1103},
		104:  hostDaemon("/usr/bin/dockerd", "dockerd", 1104),
		105:  {exe: "/usr/sbin/sshd", comm: "sshd", uid: "0", mntns: "mnt:[4026532999]", start: 1105},
		106:  {exe: "/usr/bin/kubelet", comm: "kubelet", uid: "0", mntns: hostNS, hostExe: true}, // no stat: no kernel entry
		self: hostDaemon("/usr/sbin/sshd", "sshd", 1300),                                         // the agent is guarded by agent_pid
		108:  {exe: "/usr/local/bin/wafio-waf-agent", comm: "wafio-waf-agent", uid: "999", mntns: hostNS, hostExe: true, start: 1108, cgroup: "0::/system.slice/wafio-waf-agent.service\n"},
		109:  {exe: "/usr/local/bin/wafio-waf-agent", comm: "wafio-waf-agent", uid: "1000", mntns: hostNS, hostExe: true, start: 1109, cgroup: "0::/user.slice/user-1000.slice/session-3.scope\n"},
		110:  {exe: "/usr/local/bin/wafio-waf-agent", comm: "wafio-waf-agent", uid: "1000", mntns: hostNS, hostExe: true, start: 1110},
		111:  {exe: "/usr/bin/cat", comm: "cat", uid: "1000", mntns: hostNS, hostExe: true, start: 1111},
		112:  {exe: "/usr/bin/python3", comm: "wafio-waf-agent", uid: "999", mntns: hostNS, hostExe: true, start: 1112, cgroup: "0::/system.slice/wafio-waf-agent.service\n"},
		113:  {exe: "/tmp/wafio-waf-agent", comm: "wafio-waf-agent", uid: "999", mntns: hostNS, hostExe: true, start: 1113, cgroup: "0::/system.slice/wafio-waf-agent.service\n"},
		114:  {exe: "/opt/wafio/wafio-waf-agent", comm: "wafio-waf-agent", uid: "999", mntns: hostNS, hostExe: true, start: 1114, cgroup: "0::/system.slice/wafio-waf-agent.service\n"},
		115:  {exe: "/opt/wafio/wafio-waf-agent", comm: "wafio-waf-agent", uid: "1000", mntns: hostNS, hostExe: true, start: 1115, cgroup: "0::/user.slice/user-1000.slice/session-3.scope\n"},
		// Running the genuine file, but one an account other than root can write.
		116: {exe: "/usr/local/bin/kubelet", comm: "kubelet", uid: "0", mntns: hostNS, start: 1116, untrusted: "/usr/local/bin/kubelet"},
		117: {exe: "/usr/local/bin/kubelet", comm: "kubelet", uid: "0", mntns: hostNS, start: 1117, untrusted: "/usr/local/bin/kubelet"},
		118: {exe: "/usr/sbin/sshd", comm: "sshd", uid: "0", mntns: hostNS, start: 1118, untrusted: "/usr/sbin"},
		// Not protected for another reason as well: the path says nothing the operator can fix.
		119: {exe: "/usr/sbin/sshd", comm: "sshd", uid: "1000", mntns: hostNS, start: 1119, untrusted: "/usr/sbin"},
		120: {exe: "/usr/sbin/sshd", comm: "sshd", uid: "0", mntns: hostNS, start: 1120, untrusted: "/usr/sbin", env: "LD_PRELOAD=/tmp/x.so\x00"},
		121: {exe: "/usr/local/bin/wafio-waf-agent", comm: "wafio-waf-agent", uid: "999", mntns: hostNS, start: 1121, untrusted: "/usr/local/bin/wafio-waf-agent", cgroup: "0::/user.slice/user-1000.slice/session-3.scope\n"},
	})
	got, notes, err := NewProtectedProcessSet(nil, nil).scanProtectedTGIDs(root, self)
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b protectedTGID) int { return int(a.tgid) - int(b.tgid) })
	// Only 108 and 114 get the kernel entry that marks their events verified:
	// the WAF agent in its unit as a service account, installed under
	// /usr/local/bin or /opt/wafio. 109 and 115 run it from a session scope,
	// 110 has no readable cgroup, 111 is another program, and 112 and 113 only
	// carry its name (an interpreter, a copy in /tmp) from inside the unit.
	const wafUnit = "wafio-waf-agent.service"
	want := []protectedTGID{
		{tgid: 100, startTicks: 1100, name: "sshd"},
		{tgid: 104, startTicks: 1104, name: "dockerd"},
		{tgid: 108, startTicks: 1108, configured: true, unit: wafUnit, path: "/usr/local/bin/wafio-waf-agent"},
		{tgid: 114, startTicks: 1114, configured: true, unit: wafUnit, path: "/opt/wafio/wafio-waf-agent"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("protected tgids %v, want %v", got, want)
	}
	// 116 to 118 would be protected but for the owner or mode: the path is listed
	// once for both kubelets. A non-root sshd, a preloaded one and the agent
	// outside its unit are not protected anyway.
	if want := []string{"/usr/local/bin/kubelet", "/usr/sbin"}; !slices.Equal(notes.untrusted, want) {
		t.Fatalf("untrusted paths %v, want %v", notes.untrusted, want)
	}
	if _, _, err := NewProtectedProcessSet(nil, nil).scanProtectedTGIDs(filepath.Join(root, "missing"), self); err == nil {
		t.Fatal("missing proc root not reported")
	}
}

// In a cgroup namespace of its own the agent reads a unit outside it as
// "/../../system.slice/<unit>", which never equals the unit's path. It asks
// the unit's cgroup.procs under PID 1's root instead: a process the file lists
// is a direct member, one it does not list is not, whatever its relative path
// says.
func TestUnitCheckInPrivateCgroupNamespace(t *testing.T) {
	const self = 300
	const unit = "wafio-waf-agent.service"
	const relative = "0::/../../system.slice/" + unit + "\n"
	waf := func(start uint64, cgroup string) fakeProcEntry {
		return fakeProcEntry{exe: "/usr/local/bin/wafio-waf-agent", comm: "wafio-waf-agent", uid: "999", mntns: hostNS, hostExe: true, start: start, cgroup: cgroup}
	}
	build := func(t *testing.T, selfNS, procsDir, procs string) string {
		t.Helper()
		root := fakeProc(t, map[uint32]fakeProcEntry{
			1:   hostDaemon("/usr/lib/systemd/systemd", "systemd", 1),
			108: waf(1108, relative),
			109: waf(1109, relative),
		})
		for dir, target := range map[string]string{"self": selfNS, "1": "cgroup:[4026531835]"} {
			if err := os.MkdirAll(filepath.Join(root, dir, "ns"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(root, dir, "ns", "cgroup")); err != nil {
				t.Fatal(err)
			}
		}
		if procsDir != "" {
			dir := filepath.Join(root, "1", "root", procsDir, "system.slice", unit)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(procs), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	tgids := func(root string) []uint32 {
		t.Helper()
		got, _, err := NewProtectedProcessSet(nil, nil).scanProtectedTGIDs(root, self)
		if err != nil {
			t.Fatal(err)
		}
		var pids []uint32
		for _, p := range got {
			pids = append(pids, p.tgid)
		}
		slices.Sort(pids)
		return pids
	}

	// A private namespace: only the process the unit lists is protected.
	for _, dir := range hostCgroupRoots {
		root := build(t, "cgroup:[4026532500]", dir, "42\n108\n")
		if got := tgids(root); !slices.Equal(got, []uint32{108}) {
			t.Errorf("private namespace, unit listed under %s: protected %v, want [108]", dir, got)
		}
		if !unitCheckAvailable(root) {
			t.Errorf("a readable system.slice under %s reported as unavailable", dir)
		}
	}
	// No unit directory to ask, or none of the places has system.slice at all.
	if got := tgids(build(t, "cgroup:[4026532500]", "", "")); len(got) != 0 {
		t.Errorf("private namespace without a system.slice: protected %v, want none", got)
	}
	if unitCheckAvailable(build(t, "cgroup:[4026532500]", "", "")) {
		t.Error("a private namespace with no readable system.slice reported as available")
	}
	// The same namespace as PID 1: the path in /proc/<pid>/cgroup, as before,
	// and the file of the unit is not asked.
	root := build(t, "cgroup:[4026531835]", "sys/fs/cgroup", "108\n109\n")
	if got := tgids(root); len(got) != 0 {
		t.Errorf("shared namespace, relative path: protected %v, want none", got)
	}
	if !unitCheckAvailable(build(t, "cgroup:[4026531835]", "", "")) {
		t.Error("the shared namespace reported the unit check as unavailable")
	}
	for _, pid := range []string{"108", "109"} {
		if err := os.WriteFile(filepath.Join(root, pid, "cgroup"), []byte("0::/system.slice/"+unit+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := tgids(root); !slices.Equal(got, []uint32{108, 109}) {
		t.Errorf("shared namespace, exact path: protected %v, want [108 109]", got)
	}
}

// A host agent confined to a capability subset without CAP_SYS_PTRACE gets
// EPERM on /proc/<pid>/exe of every root daemon (cap_ptrace_access_check):
// the scan then matches nothing, silently. procIdentityDenied detects that
// from pid 1's exe link; only a permission error counts.
func TestProcIdentityDenied(t *testing.T) {
	readable := fakeProc(t, map[uint32]fakeProcEntry{1: hostDaemon("/usr/lib/systemd/systemd", "systemd", 1)})
	if procIdentityDenied(readable) {
		t.Fatal("readable pid 1 exe reported as denied")
	}
	if procIdentityDenied(filepath.Join(readable, "missing")) {
		t.Fatal("a missing pid 1 is not a permission failure")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the directory permission used to simulate EPERM")
	}
	denied := fakeProc(t, map[uint32]fakeProcEntry{
		1:   hostDaemon("/usr/lib/systemd/systemd", "systemd", 1),
		200: hostDaemon("/usr/sbin/sshd", "sshd", 500),
	})
	s := NewProtectedProcessSet(nil, nil)
	if got, _, err := s.scanProtectedTGIDs(denied, 4242); err != nil || len(got) != 1 {
		t.Fatalf("readable scan = %v, %v; want sshd", got, err)
	}
	for _, pid := range []string{"1", "200"} {
		dir := filepath.Join(denied, pid)
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	}
	if !procIdentityDenied(denied) {
		t.Fatal("unreadable pid 1 exe not reported as denied")
	}
	// What the scan sees in that state: no identity, so no match, the
	// failure the self-check must name instead of reporting 0 as healthy.
	if got, _, err := s.scanProtectedTGIDs(denied, 4242); err != nil || len(got) != 0 {
		t.Fatalf("scan under denial = %v, %v", got, err)
	}
}

func TestSystemdCgroup(t *testing.T) {
	const unit = "/system.slice/wafio-waf-agent.service"
	dir := t.TempDir()
	file := filepath.Join(dir, "cgroup")
	for name, tc := range map[string]struct{ data, want string }{
		"cgroup v2":          {"0::" + unit + "\n", unit},
		"hybrid":             {"12:cpu,cpuacct:/system.slice/other.service\n1:name=systemd:" + unit + "\n0::" + unit + "\n", unit},
		"v1 only":            {"12:cpu,cpuacct:/user.slice\n1:name=systemd:" + unit + "\n", unit},
		"v1 without systemd": {"4:pids:/system.slice/x.service\n", ""},
		"v2 root":            {"0::/\n", "/"},
		"empty":              {"", ""},
		"malformed":          {"garbage\n::\n0:\n1:name=systemd\n", ""},
	} {
		if err := os.WriteFile(file, []byte(tc.data), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := systemdCgroup(file); got != tc.want {
			t.Errorf("%s: systemdCgroup(%q) = %q, want %q", name, tc.data, got, tc.want)
		}
	}
	if got := systemdCgroup(filepath.Join(dir, "missing")); got != "" {
		t.Errorf("missing file: got %q", got)
	}
}

func TestLoaderInjectionAndRootUIDs(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, "environ")
	for data, want := range map[string]bool{
		"":                                      false,
		"PATH=/usr/bin\x00HOME=/root\x00":       false,
		"LD_PRELOAD=\x00":                       false, // empty value injects nothing
		"PATH=/usr/bin\x00LD_PRELOAD=/x.so\x00": true,
		"LD_AUDIT=/x.so":                        true,
		"LD_LIBRARY_PATH=/tmp\x00":              true,
	} {
		if err := os.WriteFile(env, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, size, err := loaderInjection(env); got != want || size != len(data) || err != nil {
			t.Errorf("loaderInjection(%q) = %v %d %v, want %v", data, got, size, err, want)
		}
	}
	status := filepath.Join(dir, "status")
	for data, want := range map[string]tri{
		"Uid:\t0\t0\t0\t0\n":    triYes,
		"Uid:\t1000\t0\t0\t0\n": triNo,
		"Uid:\t0\t0\t0\t1000\n": triNo,
		"Name:\tx\n":            triUnknown,
	} {
		if err := os.WriteFile(status, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := rootUIDs(status); got != want {
			t.Errorf("rootUIDs(%q) = %v, want %v", data, got, want)
		}
	}
	if rootUIDs(filepath.Join(dir, "missing")) != triUnknown {
		t.Error("unreadable status must be unknown")
	}
}

// ── /proc/<pid>/stat start time ────────────────────────────────────────────

// statLine builds a stat record whose field 22 is starttime; fields 3..21 are
// filler. comm may contain spaces and parentheses, as the kernel allows.
func statLine(comm string, starttime uint64) []byte {
	return statLineFlags(comm, starttime, 9)
}

// statLineFlags is statLine with field 9 (flags) set.
func statLineFlags(comm string, starttime, flags uint64) []byte {
	return statLineEnv(comm, starttime, flags, 0)
}

// statLineEnv is the record of a loaded program whose initial environment is
// env bytes long.
func statLineEnv(comm string, starttime, flags uint64, env int) []byte {
	fields := []string{"S"}
	for i := 4; i <= 21; i++ {
		if i == 9 {
			fields = append(fields, strconv.FormatUint(flags, 10))
			continue
		}
		fields = append(fields, strconv.Itoa(i))
	}
	fields = append(fields, strconv.FormatUint(starttime, 10), "1000", "200")
	for i := 25; i <= 49; i++ {
		fields = append(fields, strconv.Itoa(i))
	}
	fields = append(fields, "5000", strconv.Itoa(5000+env), "0")
	return []byte("4321 (" + comm + ") " + strings.Join(fields, " ") + "\n")
}

func TestParseProcStatStartTicks(t *testing.T) {
	for _, comm := range []string{"sleep", "a b", "x) S 1 2 (y", ")"} {
		got, err := parseProcStatStartTicks(statLine(comm, 98765))
		if err != nil || got != 98765 {
			t.Errorf("comm %q: got %d, %v", comm, got, err)
		}
	}
	for _, bad := range []string{"", "4321 sleep S 1", "4321 (sleep) S 1 2 3", "4321 (sleep) " + strings.Repeat("x ", 25)} {
		if _, err := parseProcStatStartTicks([]byte(bad)); err == nil {
			t.Errorf("malformed stat %q accepted", bad)
		}
	}
}

func TestVerifyStartTime(t *testing.T) {
	const ticks = 98765
	stat := statLine("victim", ticks)
	// start_boottime anywhere inside the same 10ms tick converts to the same
	// USER_HZ value (nsec_to_clock_t truncates).
	for _, ns := range []uint64{ticks * 10_000_000, ticks*10_000_000 + 9_999_999} {
		if err := verifyStartTime(stat, ns); err != nil {
			t.Errorf("ns %d: %v", ns, err)
		}
	}
	for _, ns := range []uint64{(ticks + 1) * 10_000_000, ticks*10_000_000 - 1} {
		if err := verifyStartTime(stat, ns); !errors.Is(err, errStartTimeMismatch) {
			t.Errorf("ns %d: want mismatch, got %v", ns, err)
		}
	}
	if err := verifyStartTime(stat, 0); err == nil {
		t.Error("missing event identity verified")
	}
	if err := verifyStartTime([]byte("garbage"), ticks*10_000_000); err == nil {
		t.Error("malformed stat verified")
	}
}

// sshd has two processes for each client before its login, so a crowd of
// clients must not push the other protected programs out of the kernel set.
func TestKernelSetCapLeavesEveryNameItsPlace(t *testing.T) {
	var all []protectedTGID
	for i := range uint32(600) {
		all = append(all, protectedTGID{tgid: 10000 + i, startTicks: uint64(5000 + i), name: "sshd"})
	}
	all = append(all,
		protectedTGID{tgid: 20000, startTicks: 900000, configured: true, unit: "wafio-waf-agent.service", path: "/usr/local/bin/wafio-waf-agent"},
		protectedTGID{tgid: 30000, startTicks: 900001, configured: true, path: "/opt/db"})
	var kept []uint32
	for _, p := range keepImportant(all, 3) {
		kept = append(kept, p.tgid)
	}
	slices.Sort(kept)
	if want := []uint32{10000, 20000, 30000}; !slices.Equal(kept, want) {
		t.Errorf("kept %v, want the oldest sshd, the WAF agent and the configured path: %v", kept, want)
	}
}

func TestKernelSetCapLeavesEveryPathItsPlace(t *testing.T) {
	var all []protectedTGID
	for i := range uint32(1100) {
		all = append(all, protectedTGID{tgid: 10000 + i, startTicks: uint64(5000 + i), configured: true, path: "/opt/many"})
	}
	all = append(all,
		protectedTGID{tgid: 20000, startTicks: 900000, configured: true, path: "/opt/db"},
		protectedTGID{tgid: 20001, startTicks: 900001, configured: true, path: "/opt/db"},
		protectedTGID{tgid: 30000, startTicks: 999999, name: "sshd"})
	kept := map[uint32]bool{}
	for _, p := range keepImportant(all, maxProtectedTGIDs) {
		kept[p.tgid] = true
	}
	if len(kept) != maxProtectedTGIDs {
		t.Fatalf("kept %d entries", len(kept))
	}
	for _, tgid := range []uint32{30000, 20000, 20001, 10000} {
		if !kept[tgid] {
			t.Errorf("tgid %d lost its place", tgid)
		}
	}
	if kept[11099] {
		t.Error("the newest process of the crowded path was kept")
	}
	if all[0].tgid != 10000 {
		t.Error("the input was reordered")
	}
}

// Tencent Cloud's security agent is built in: protected by the exact path of its
// file and only as root, also when the configuration lists that path again.
func TestBuiltinRootExe(t *testing.T) {
	const exe = "/usr/local/qcloud/YunJing/YDEyes/YDService"
	user := hostDaemon(exe, "YDService", 201)
	user.uid = "1000"
	preload := hostDaemon(exe, "YDService", 202)
	preload.env = "LD_PRELOAD=/tmp/x.so\x00"
	otherNS := hostDaemon(exe+" (deleted)", "YDService", 207)
	otherNS.mntns = "mnt:[4026532999]"
	apart := hostDaemon(exe, "YDService", 208) // the same file, in a mount namespace of its own
	apart.mntns = otherNS.mntns
	proc := fakeProc(t, map[uint32]fakeProcEntry{
		1:   hostDaemon("/usr/lib/systemd/systemd", "systemd", 1),
		200: hostDaemon(exe, "ParseLoop", 200),
		201: user,
		202: preload,
		203: hostDaemon("/usr/local/qcloud/YunJing/YDService", "YDService", 203), // another path
		204: hostDaemon("/usr/bin/YDService", "YDService", 204),                  // the name alone
		205: {exe: exe, comm: "YDService", uid: "0", mntns: hostNS, start: 205},  // another file at the path
		206: hostDaemon(exe+" (deleted)", "YDService", 206),                      // updated on disk
		207: otherNS,
		208: apart,
	})
	for label, cfg := range map[string]ProtectedProcessConfig{
		"built in":         {},
		"listed again":     {ExePaths: []string{exe}},
		"listed, replaced": {ExePaths: []string{exe}, ReplaceDefaults: true},
	} {
		s := NewProtectedProcessSetFromConfig(cfg)
		found, _, err := s.scanProtectedTGIDs(proc, 4242)
		if err != nil {
			t.Fatal(err)
		}
		var pids []uint32
		for _, p := range found {
			pids = append(pids, p.tgid)
			if img, _ := p.image(); p.configured || img != (protectedImage{Flags: protectedImageRoot}) {
				t.Errorf("%s: pid %d: configured %t, image %+v, want root only", label, p.tgid, p.configured, img)
			}
		}
		slices.Sort(pids)
		if !slices.Equal(pids, []uint32{200, 206}) {
			t.Errorf("%s: protected %v, want 200 and 206", label, pids)
		}
		if img := s.imagePaths()[exe]; img != (protectedImage{Flags: protectedImageRoot}) {
			t.Errorf("%s: image of the path %+v, want root only", label, img)
		}
		if hint := s.UnboundHint(); hint != "" {
			t.Errorf("%s: every host would log %q", label, hint)
		}
	}
	replaced := NewProtectedProcessSetFromConfig(ProtectedProcessConfig{Names: []string{"haproxy"}, ReplaceDefaults: true})
	if found, _, err := replaced.scanProtectedTGIDs(proc, 4242); err != nil || len(found) != 0 {
		t.Errorf("replaced defaults still protect %+v (%v)", found, err)
	}
	if img, listed := replaced.imagePaths()[exe]; listed {
		t.Errorf("replaced defaults still trust the file: %+v", img)
	}
}

// Bound to a unit by the operator, a built-in root path still needs root, and
// the kernel, which cannot ask for both, gets the root condition.
func TestBuiltinRootExeBoundToAUnit(t *testing.T) {
	const exe, unit = "/usr/local/qcloud/YunJing/YDEyes/YDService", "yd.service"
	root := hostDaemon(exe, "YDService", 300)
	root.cgroup = "0::/system.slice/" + unit + "\n"
	user := root
	user.uid, user.start = "1000", 301
	proc := fakeProc(t, map[uint32]fakeProcEntry{1: hostDaemon("/usr/lib/systemd/systemd", "systemd", 1), 300: root, 301: user})
	for _, pid := range []uint32{300, 301} { // a bound path also needs an untraced process
		status := filepath.Join(procDir(proc, pid), "status")
		data, err := os.ReadFile(status)
		if err == nil {
			err = os.WriteFile(status, append(data, "TracerPid:\t0\n"...), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	s := NewProtectedProcessSetFromConfig(ProtectedProcessConfig{ExePaths: []string{exe + "@" + unit}})
	found, _, err := s.scanProtectedTGIDs(proc, 4242)
	if err != nil || len(found) != 1 || found[0].tgid != 300 {
		t.Fatalf("protected %+v (%v), want 300", found, err)
	}
	want := protectedImage{Flags: protectedImageRoot}
	if img, _ := found[0].image(); img != want {
		t.Errorf("image of the process %+v, want root only", img)
	}
	if img := s.imagePaths()[exe]; img != want {
		t.Errorf("image of the path %+v, want root only", img)
	}
}
