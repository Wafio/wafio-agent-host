//go:build linux

package integration

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/wafio/wafio-agent-host/internal/ebpf"
)

const (
	labServiceDir = "/sys/fs/cgroup/system.slice/wafio-waf-agent.service"
	// labUIDRead is longer than the lab firewall takes to read the users again.
	labUIDRead = 17 * time.Second
)

// dialAs opens a connection with a socket of uid.
func dialAs(uid int, dst string) (net.Conn, string) {
	runtime.LockOSThread() // the user is that of the thread
	defer runtime.UnlockOSThread()
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSUID, uintptr(uid), 0, 0)
	defer func() { _, _, _ = unix.RawSyscall(unix.SYS_SETFSUID, 0, 0, 0) }()
	c, err := net.DialTimeout("tcp", dst, 2*time.Second)
	return c, netResult(err)
}

// delivered sends a byte and reports whether the other side acknowledged it.
func delivered(t *testing.T, c *net.TCPConn) bool {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("x")); err != nil {
		return false
	}
	unacked := 1
	for range 100 {
		time.Sleep(20 * time.Millisecond)
		if err := raw.Control(func(fd uintptr) { unacked, _ = unix.IoctlGetInt(int(fd), unix.TIOCOUTQ) }); err != nil || unacked == 0 {
			break
		}
	}
	return unacked == 0
}

// labService runs a process of uid in the cgroup of the WAF agent's service, as
// systemd does, and returns what stops the service.
func labService(t *testing.T, uid uint32) (stop func()) {
	t.Helper()
	if err := os.MkdirAll(labServiceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("cat")
	if _, err := cmd.StdinPipe(); err != nil { // open until the process ends
		t.Fatal(err)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(labServiceDir, "cgroup.procs"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o644); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		for range 50 { // the kernel lets go of the process a moment later
			if os.Remove(labServiceDir) == nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Errorf("%s stays", labServiceDir)
	}
	t.Cleanup(stop)
	return stop
}

// labBridged is a second pair whose peer is a member of the bridge of n, as a
// container with an address of the host's network.
func labBridged(t *testing.T, n *labNet) *labNet {
	t.Helper()
	c := newLabPair(t, "wb", 20)
	member, err := netlink.LinkByName(c.hostIf)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := netlink.LinkByName(n.upperIf)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMaster(member, bridge); err != nil {
		t.Fatal(err)
	}
	addr := n.hostAddr.As4()
	addr[3] = 9
	c.send("addr %s/24", netip.AddrFrom4(addr))
	if got := c.expect("addr", 5*time.Second); got != "ok" {
		t.Fatalf("addr: %s", got)
	}
	return c
}

// Under egress Deny All only the agents open connections to the control plane
// when the policy says so: root, and the user of the WAF agent's service, also
// right after a restart of the service. Other processes need a rule.
func TestVMScenarioControlPlaneForAgents(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("VM scenarios only (WAFIO_EBPF_VM_SCENARIOS=1)")
	}
	const root, waf, other, moved = 0, 990, 1000, 991
	n := newLabNet(t)
	labUpper(t, n, "bridge")
	routed, bridged := labContainer(t, n), labBridged(t, n)
	cp := labServer(n, 9090)
	stop := labService(t, waf)
	m := denyFirewall(t, n, "egress", "agents")
	if err := m.SetControlPlaneEndpoints([]netip.AddrPort{netip.MustParseAddrPort(cp)}); err != nil {
		t.Fatal(err)
	}
	config := newestMap(t, "wafio_port_policy_config", cebpf.Array)
	const anyProcess, agentsOnly, unknown = 0, 1, 2
	allow := func(mode uint32) {
		t.Helper()
		cfg := ebpf.PortPolicyConfig{Enabled: 1, DefaultEgress: 1, Pad: mode << 16}
		if err := config.Put(uint32(0), &cfg); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(when string, want map[int]string) {
		t.Helper()
		for uid, result := range want {
			c, got := dialAs(uid, cp)
			if c != nil {
				_ = c.Close()
			}
			if got != result {
				t.Errorf("%s: user %d gets %s, want %s", when, uid, got, result)
			}
		}
	}

	allow(anyProcess)
	expect("any process may", map[int]string{root: "ok", waf: "ok", other: "ok"})
	open, result := dialAs(other, cp)
	if open == nil {
		t.Fatalf("connection before the change: %s", result)
	}
	defer open.Close()
	allow(agentsOnly)
	expect("agents only", map[int]string{root: "ok", waf: "ok", other: "timeout"})
	if !delivered(t, open.(*net.TCPConn)) {
		t.Error("a connection from before the change ended")
	}
	// The process of a routed packet is unknown; one on the bridge keeps its socket.
	for uid, results := range map[int][2]string{root: {"ok", "ok"}, other: {"ok", "timeout"}} {
		for i, c := range []*labNet{routed, bridged} {
			c.send("dialas %d %s", uid, cp)
			if got := c.expect("dialas", 5*time.Second); got != results[i] {
				t.Errorf("user %d in container %d gets %s, want %s", uid, i, got, results[i])
			}
		}
	}

	stop()
	stop = labService(t, waf)
	expect("restarted before the next read", map[int]string{waf: "ok", other: "timeout"})
	stop()
	time.Sleep(labUIDRead)
	stop = labService(t, waf)
	expect("restarted after a read found it stopped", map[int]string{waf: "ok", other: "timeout"})
	stop()
	labService(t, moved)
	time.Sleep(labUIDRead)
	expect("under another user", map[int]string{root: "ok", moved: "ok", waf: "timeout"})

	allow(unknown)
	expect("a mode of a later version", map[int]string{other: "ok"})
	allow(agentsOnly)
	if err := m.AddPortPolicy(ebpf.PortPolicyAPI{Port: 9090, Proto: "tcp", Direction: "egress", Action: "allow"}); err != nil {
		t.Fatal(err)
	}
	expect("with a rule", map[int]string{other: "ok"})
}
