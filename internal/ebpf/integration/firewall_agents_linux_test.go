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
	"strings"
	"syscall"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
	"golang.org/x/sys/unix"

	"github.com/wafio/wafio-agent-host/internal/ebpf"
)

const (
	labServiceDir = "/sys/fs/cgroup/system.slice/wafio-waf-agent.service"
	// labUIDRead is longer than 60 polls of 50 ms, after which the users are read again.
	labUIDRead = 4 * time.Second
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

// controlPlaneLab starts the firewall on n under egress Deny All, with a control
// plane on the peer.
func controlPlaneLab(t *testing.T, n *labNet) (m *ebpf.Manager, addr string) {
	t.Helper()
	addr = labServer(n, 9090)
	m = denyFirewall(t, n, "egress", "agents")
	if err := m.SetControlPlaneEndpoints([]netip.AddrPort{netip.MustParseAddrPort(addr)}); err != nil {
		t.Fatal(err)
	}
	return m, addr
}

func agentsOnly(t *testing.T, m *ebpf.Manager) {
	t.Helper()
	cfg := ebpf.PortPolicyConfigAPI{Enabled: true, DefaultEgress: "deny", ControlPlaneEgress: hostpolicy.ControlPlaneEgressAgentsOnly}
	if err := m.UpdatePortPolicyConfig(cfg); err != nil {
		t.Fatal(err)
	}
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
	n.pollMs = 50
	stop := labService(t, waf)
	m, cp := controlPlaneLab(t, n)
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

	expect("any process may", map[int]string{root: "ok", waf: "ok", other: "ok"})
	open, result := dialAs(other, cp)
	if open == nil {
		t.Fatalf("connection before the change: %s", result)
	}
	defer open.Close()
	agentsOnly(t, m)
	expect("agents only", map[int]string{root: "ok", waf: "ok", other: "timeout"})
	if !delivered(t, open.(*net.TCPConn)) {
		t.Error("a connection from before the change ended")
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

	later := ebpf.PortPolicyConfig{Enabled: 1, DefaultEgress: 1, Pad: 2 << 16}
	if err := newestMap(t, "wafio_port_policy_config", cebpf.Array).Put(uint32(0), &later); err != nil {
		t.Fatal(err)
	}
	expect("a value of a later version", map[int]string{other: "ok"})
	agentsOnly(t, m)
	if err := m.AddPortPolicy(ebpf.PortPolicyAPI{Port: 9090, Proto: "tcp", Direction: "egress", Action: "allow"}); err != nil {
		t.Fatal(err)
	}
	expect("with a rule", map[int]string{other: "ok"})
}

// The process behind a routed packet is unknown. A container on the bridge of the
// protected interface, or with a macvlan of it, keeps its sockets, so its numeric
// user counts.
func TestVMScenarioControlPlaneForContainers(t *testing.T) {
	if !vmScenariosEnabled() {
		t.Skip("VM scenarios only (WAFIO_EBPF_VM_SCENARIOS=1)")
	}
	const root, other = 0, 1000
	for _, tc := range []struct {
		network string
		join    func(t *testing.T, n *labNet) *labNet
		other   string // what the other user gets
	}{
		{"routed", labContainer, "ok"},
		{"bridge", func(t *testing.T, n *labNet) *labNet {
			labUpper(t, n, "bridge")
			c := newLabPair(t, "wb", 20)
			if err := netlink.LinkSetMaster(labLink(t, c.hostIf), labLink(t, n.upperIf)); err != nil {
				t.Fatal(err)
			}
			c.join("wbp"+strings.TrimPrefix(c.hostIf, "wbh"), n.hostAddr)
			return c
		}, "timeout"},
		{"macvlan", labMacvlan, "timeout"},
		{"macvlan, unprivileged", func(t *testing.T, n *labNet) *labNet {
			labPeerUsers = 100000
			t.Cleanup(func() { labPeerUsers = 0 })
			return labMacvlan(t, n)
		}, "timeout"},
	} {
		t.Run(tc.network, func(t *testing.T) {
			n := newLabNet(t)
			container := tc.join(t, n)
			m, cp := controlPlaneLab(t, n)
			dial := func(when string, want map[int]string) {
				t.Helper()
				for uid, result := range want {
					container.send("dialas %d %s", uid, cp)
					if got := container.expect("dialas", 5*time.Second); got != result {
						t.Errorf("%s: user %d gets %s, want %s", when, uid, got, result)
					}
				}
			}
			dial("any process may", map[int]string{root: "ok", other: "ok"})
			agentsOnly(t, m)
			dial("agents only", map[int]string{root: "ok", other: tc.other})
		})
	}
}

// labMacvlan is a container with a macvlan of the protected interface.
func labMacvlan(t *testing.T, n *labNet) *labNet {
	t.Helper()
	c := newLabPair(t, "wm", 21)
	attrs := netlink.NewLinkAttrs()
	attrs.Name, attrs.ParentIndex = "wmv"+strings.TrimPrefix(c.hostIf, "wmh"), labLink(t, n.hostIf).Attrs().Index
	vlan := &netlink.Macvlan{LinkAttrs: attrs, Mode: netlink.MACVLAN_MODE_BRIDGE}
	if err := netlink.LinkAdd(vlan); err != nil {
		t.Skipf("no macvlan on this kernel: %v", err)
	}
	if err := netlink.LinkSetNsPid(vlan, c.cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	c.join(attrs.Name, n.hostAddr)
	return c
}

func labLink(t *testing.T, name string) netlink.Link {
	t.Helper()
	l, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// join gives the interface name of the container n an address in the network of
// host.
func (n *labNet) join(name string, host netip.Addr) {
	n.t.Helper()
	addr := host.As4()
	addr[3] = 9
	n.send("join %s %s/24", name, netip.AddrFrom4(addr))
	if got := n.expect("join", 5*time.Second); got != "ok" {
		n.t.Fatalf("join: %s", got)
	}
}
