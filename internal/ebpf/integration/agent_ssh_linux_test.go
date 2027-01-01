//go:build linux

package integration

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wafio/wafio-agent-host/internal/ebpf"
)

// sshLabDir holds the OpenSSH client, the keys and the shell of the accounts in
// the lab's initramfs (scripts/kernel-lab/Dockerfile).
const sshLabDir = "/sshlab"

// sshHost puts the server programs of image where a host has them, writes the
// accounts, keys and configuration, and starts two sshd: one on 2222, and one on
// 2223 that gets the keys from a command which takes longer than a refresh.
func sshHost(t *testing.T, h *killLab, image string) {
	t.Helper()
	const disk = "/mnt/ssh"
	for _, dir := range []string{disk, "/usr/sbin", "/usr/lib/openssh", "/usr/local/libexec", "/run/sshd", "/root/.ssh", "/home/alice/.ssh"} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("/bin/mount", "-t", "ext4", "-o", "loop", image, disk).CombinedOutput(); err != nil {
		t.Fatalf("mount %s: %v %s", image, err, out)
	}
	t.Cleanup(func() { _ = unix.Unmount(disk, unix.MNT_DETACH) })
	for from, to := range map[string]string{disk + "/sbin": "/usr/sbin", disk + "/openssh": "/usr/lib/openssh"} {
		if err := unix.Mount(from, to, "", unix.MS_BIND, ""); err != nil {
			t.Fatalf("mount %s: %v", to, err)
		}
		t.Cleanup(func() { _ = unix.Unmount(to, unix.MNT_DETACH) })
	}

	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(sshLabDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(data)) + "\n"
	}
	write := func(path, data string, mode os.FileMode, uid int) {
		if err := errors.Join(os.WriteFile(path, []byte(data), mode), os.Chmod(path, mode), os.Chown(path, uid, uid)); err != nil {
			t.Fatal(err)
		}
	}
	hash := strings.TrimSpace(read("hash"))
	write("/etc/passwd", fmt.Sprintf("root:x:0:0::/root:%[1]s/bash\nsshd:x:%[2]d:65534::/run/sshd:/bin/false\n"+
		"alice:x:1000:1000::/home/alice:%[1]s/bash\nakc:x:997:997::/:/bin/false\n", sshLabDir, labLogin), 0o644, 0)
	write("/etc/group", "root:x:0:\nshadow:x:42:\ntty:x:5:\nalice:x:1000:\nakc:x:997:\nnogroup:x:65534:\n", 0o644, 0)
	write("/etc/shadow", "root:*:20000:0:99999:7:::\nsshd:!:20000::::::\nalice:"+hash+":20000:0:99999:7:::\nakc:*:20000:0:99999:7:::\n", 0o640, 0)
	if err := os.Chown("/etc/shadow", 0, 42); err != nil {
		t.Fatal(err)
	}
	for home, uid := range map[string]int{"/root": 0, "/home/alice": 1000} {
		write(home+"/.ssh/authorized_keys", read("key.pub"), 0o600, uid)
		if err := errors.Join(os.Chown(home, uid, uid), os.Chown(home+"/.ssh", uid, uid)); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"/home", "/run", "/run/sshd", "/etc", "/usr/local/libexec"} {
		if err := errors.Join(os.Chown(dir, 0, 0), os.Chmod(dir, 0o755)); err != nil { //nolint:gosec // G302: as on a host
			t.Fatal(err)
		}
	}
	write(sshLabDir+"/askpass", "#!"+sshLabDir+"/bash\necho lab-pw\n", 0o755, 0)
	write("/usr/local/libexec/akc", "#!"+sshLabDir+"/bash\nread -rt 6 <> /run/akc\necho \"$(<"+sshLabDir+"/key.pub)\"\n", 0o755, 0)
	if err := errors.Join(syscall.Mkfifo("/run/akc", 0o666), os.Chmod("/run/akc", 0o666)); err != nil { //nolint:gosec // G302: the command only waits on it
		t.Fatal(err)
	}
	common := "HostKey " + sshLabDir + "/host\nUsePAM yes\nPermitRootLogin yes\nPidFile none\nListenAddress 127.0.0.1\nPerSourcePenalties no\nSubsystem sftp internal-sftp\n"
	write("/etc/sshd_2222", "Port 2222\n"+common, 0o644, 0)
	write("/etc/sshd_2223", "Port 2223\n"+common+"AuthorizedKeysFile none\nAuthorizedKeysCommand /usr/local/libexec/akc\nAuthorizedKeysCommandUser akc\n", 0o644, 0)
	for _, config := range []string{"/etc/sshd_2222", "/etc/sshd_2223"} {
		cmd := exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", config)
		cmd.Stderr = os.Stderr
		h.start(t, cmd)
	}
	if !within(20*time.Second, func() bool {
		for _, port := range []string{"2222", "2223"} {
			c, err := net.Dial("tcp", "127.0.0.1:"+port)
			if err != nil {
				return false
			}
			_ = c.Close()
		}
		return true
	}) {
		t.Fatal("sshd does not listen")
	}
}

// sshClient runs ssh or sftp and requires want in what it prints.
func sshClient(t *testing.T, name, want, client string, env []string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(sshLabDir, client), append([]string{ //nolint:gosec // G204: the lab's own client
		"-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR", "-o", "IdentitiesOnly=yes", "-i", sshLabDir + "/key"}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), want) {
		t.Errorf("%s: the login fails: %v: %s", name, err, out)
	}
}

// Under Kill policies on the UID calls, on /etc/shadow and on the OpenSSH
// names, every login to the real OpenSSH server with PAM works, and the
// password helper that a user starts is still killed.
func TestVMScenarioAgentSSH(t *testing.T) {
	bin, image := os.Getenv("WAFIO_TEST_AGENT"), os.Getenv("WAFIO_TEST_SSH_IMAGE")
	if bin == "" || image == "" {
		t.Skip("set WAFIO_TEST_AGENT and WAFIO_TEST_SSH_IMAGE in the kernel lab")
	}
	h := newKillLab(t, bin)
	sshHost(t, h, image)

	kill := func(id uint32, kernel bool, comm, mode string, events ...string) ebpf.EnforcementPolicy {
		return ebpf.EnforcementPolicy{ID: id, Name: fmt.Sprint(id), Enabled: true, EventTypes: events, MatchComm: comm,
			MatchCommMode: mode, Action: "kill", KillAcknowledged: true, KernelEnforce: kernel}
	}
	calls := []string{"openat", "socket", "connect", "setuid", "setgid", "prctl", "clone", "unlink", "bind", "listen"}
	helper := kill(2, true, "unix_chkpwd", "exact", "prctl")
	asRoot := kill(4, false, "sshd", "substring", calls...)
	asRoot.MatchUID = new(uint32)
	id := h.plane.set(t, false, kill(1, true, "", "", "setuid", "setgid"), helper,
		openPolicy(3, "/etc/shadow", "kill", "standard"), asRoot, kill(5, false, "sshd-auth", "exact", calls...))
	h.startAgent(t)
	h.plane.wait(t, id)

	const echo = "echo LOGIN-$((3-2))"
	batch := filepath.Join(h.dir, "batch")
	if err := os.WriteFile(batch, []byte("ls -l /home/alice/.ssh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshClient(t, "key", "LOGIN-1", "ssh", nil, "-p", "2222", "-o", "BatchMode=yes", "alice@127.0.0.1", echo)
	sshClient(t, "root", "LOGIN-1", "ssh", nil, "-p", "2222", "-o", "BatchMode=yes", "root@127.0.0.1", echo)
	sshClient(t, "password", "LOGIN-1", "ssh", []string{"SSH_ASKPASS=" + sshLabDir + "/askpass", "SSH_ASKPASS_REQUIRE=force"},
		"-p", "2222", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", "alice@127.0.0.1", echo)
	sshClient(t, "sftp", "authorized_keys", "sftp", nil, "-S", sshLabDir+"/ssh", "-P", "2222", "-o", "BatchMode=yes", "-b", batch, "alice@127.0.0.1")
	sshClient(t, "AuthorizedKeysCommand", "LOGIN-1", "ssh", nil, "-p", "2223", "-o", "BatchMode=yes", "alice@127.0.0.1", echo)
	for _, e := range h.log(t) {
		if e.Action == "kill" && e.Success {
			t.Errorf("killed: %s (uid %d) at %s by policy %d", e.Event.Comm, e.Event.UID, e.Event.EventName, e.PolicyID)
		}
	}

	// The kernel rule on the UID calls goes first: the test changes user itself.
	h.plane.wait(t, h.plane.set(t, false, helper))
	// The kill follows the event, and the helper can end first: one kill in
	// five runs is asked for.
	var runs []string
	killed := false
	for i := 0; i < 5 && !killed; i++ {
		cmd := exec.Command("/usr/sbin/unix_chkpwd", "alice", "nonull")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
		cmd.Stdin = strings.NewReader("lab-pw\x00")
		_ = cmd.Run()
		runs = append(runs, fmt.Sprint(cmd.ProcessState))
		status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
		killed = ok && status.Signaled() && status.Signal() == syscall.SIGKILL
	}
	if !killed {
		t.Errorf("unix_chkpwd started by a user: %v, want one of them killed", runs)
	}
	h.stopAgent(t)
}
