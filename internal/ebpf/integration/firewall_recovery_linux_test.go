//go:build linux

package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"github.com/wafio/wafio-agent-host/internal/ebpf"
	"golang.org/x/sys/unix"
)

// recoveryLab is a veth pair of its own, without a peer process: these tests
// are about the hooks of the interface, not about traffic.
type recoveryLab struct {
	t          *testing.T
	name, peer string
	cfg        ebpf.ManagerConfig
}

func newRecoveryLab(t *testing.T) *recoveryLab {
	t.Helper()
	dir := os.Getenv("WAFIO_TEST_BPF_DIR")
	if os.Geteuid() != 0 || dir == "" {
		t.Fatal("root and WAFIO_TEST_BPF_DIR required")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatalf("remove memlock: %v", err)
	}
	id := os.Getpid() % 100000
	l := &recoveryLab{t: t, name: fmt.Sprintf("wrh%d", id), peer: fmt.Sprintf("wrp%d", id)}
	l.cfg = ebpf.ManagerConfig{
		Interface:     l.name,
		XDPObjectPath: filepath.Join(dir, "wafio_xdp.o"),
		TCObjectPath:  filepath.Join(dir, "wafio_tc.o"),
		PinPath:       fmt.Sprintf("/sys/fs/bpf/wafio-recovery-%d", os.Getpid()),
	}
	t.Cleanup(l.remove)
	return l
}

func (l *recoveryLab) add(mtu int) {
	l.t.Helper()
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: l.name, MTU: mtu}, PeerName: l.peer, PeerMTU: uint32(mtu)}
	if err := netlink.LinkAdd(veth); err != nil {
		l.t.Fatalf("create the veth pair: %v", err)
	}
	for _, name := range []string{l.name, l.peer} {
		if err := netlink.LinkSetUp(l.link(name)); err != nil {
			l.t.Fatal(err)
		}
	}
}

func (l *recoveryLab) link(name string) netlink.Link {
	l.t.Helper()
	found, err := netlink.LinkByName(name)
	if err != nil {
		l.t.Fatal(err)
	}
	return found
}

func (l *recoveryLab) remove() {
	if found, err := netlink.LinkByName(l.name); err == nil {
		_ = netlink.LinkDel(found)
	}
}

func (l *recoveryLab) start(cfg ebpf.ManagerConfig) *ebpf.Manager {
	l.t.Helper()
	m := ebpf.NewManager(cfg, nil)
	if err := m.Start(context.Background()); err != nil {
		l.t.Fatalf("start: %v", err)
	}
	l.t.Cleanup(func() { _ = m.Stop() })
	return m
}

func (l *recoveryLab) xdpProgram(name string) uint32 {
	l.t.Helper()
	xdp := l.link(name).Attrs().Xdp
	if xdp == nil || !xdp.Attached {
		return 0
	}
	return xdp.ProgId
}

// tcFilters lists the legacy bpf filters of a parent by program id.
func (l *recoveryLab) tcFilters(parent uint32) (ids []int) {
	l.t.Helper()
	filters, err := netlink.FilterList(l.link(l.name), parent)
	if err != nil {
		l.t.Fatal(err)
	}
	for _, f := range filters {
		if b, ok := f.(*netlink.BpfFilter); ok {
			ids = append(ids, b.Id)
		}
	}
	return ids
}

// detachLinks detaches, as bpftool link detach does, the links of the
// interface that match, and returns how many.
func (l *recoveryLab) detachLinks(match func(*link.Info) bool) (detached int) {
	l.t.Helper()
	it := new(link.Iterator)
	defer it.Close()
	for it.Next() {
		info, err := it.Link.Info()
		if err != nil || !match(info) {
			continue
		}
		d, ok := it.Link.(interface{ Detach() error })
		if !ok {
			l.t.Fatalf("link %d cannot be detached", it.ID)
		}
		if err := d.Detach(); err != nil {
			l.t.Fatalf("detach link %d: %v", it.ID, err)
		}
		detached++
	}
	if err := it.Err(); err != nil {
		l.t.Fatal(err)
	}
	return detached
}

func (l *recoveryLab) detachXDP() {
	l.t.Helper()
	index := uint32(l.link(l.name).Attrs().Index) //nolint:gosec // G115: an interface index
	if n := l.detachLinks(func(i *link.Info) bool { x := i.XDP(); return x != nil && x.Ifindex == index }); n != 1 {
		l.t.Fatalf("detached %d XDP links, want 1", n)
	}
}

// foreignXDP attaches another program, one that passes every packet.
func (l *recoveryLab) foreignXDP() (close func()) {
	l.t.Helper()
	prog, err := cebpf.NewProgram(&cebpf.ProgramSpec{
		Name: "other_xdp", Type: cebpf.XDP, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 2), asm.Return()}, // XDP_PASS
	})
	if err != nil {
		l.t.Fatal(err)
	}
	attached, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: l.link(l.name).Attrs().Index})
	if err != nil {
		l.t.Fatal(err)
	}
	var closed bool
	close = func() {
		if !closed {
			closed = true
			_ = attached.Close()
			_ = prog.Close()
		}
	}
	l.t.Cleanup(close)
	return close
}

func recoveryScenario(t *testing.T) *recoveryLab {
	t.Helper()
	if !vmScenariosEnabled() {
		t.Skip("set WAFIO_EBPF_VM_SCENARIOS=1 inside the disposable VM")
	}
	return newRecoveryLab(t)
}

// A driver that refuses native XDP gets the program in generic mode in auto
// mode, and an error in a mode set by hand.
func TestVMScenarioNativeXDPRefused(t *testing.T) {
	l := recoveryScenario(t)
	l.add(9000) // above what veth takes natively

	cfg := l.cfg
	cfg.XDPMode = ebpf.XDPModeDriver
	byHand := ebpf.NewManager(cfg, nil)
	err := byHand.Start(context.Background())
	if err == nil {
		_ = byHand.Stop()
		t.Fatal("native mode set by hand started with an MTU the driver refuses")
	}
	t.Logf("native mode by hand: %v", err)
	if !ebpf.LastingStartError(err) {
		t.Fatal("a refused MTU is not counted as lasting")
	}
	if st := byHand.Status(); st.Running || st.XDPAttached || l.xdpProgram(l.name) != 0 {
		t.Fatalf("after the refusal: %+v", st)
	}

	m := l.start(l.cfg)
	st := m.Status()
	if !st.Running || !st.XDPAttached || st.XDPMode != "skb" {
		t.Fatalf("auto mode: running=%t xdp=%t mode=%q", st.Running, st.XDPAttached, st.XDPMode)
	}
	if mode := l.link(l.name).Attrs().Xdp.AttachMode; mode != 2 { // XDP_ATTACHED_SKB
		t.Fatalf("attach mode %d, want generic", mode)
	}
}

// What makes a start fail for a while is told apart from what will not pass,
// without a load where one is not needed, and the same manager starts once it
// is gone.
func TestVMScenarioStartFailsAndPasses(t *testing.T) {
	l := recoveryScenario(t)
	m := ebpf.NewManager(l.cfg, nil)
	t.Cleanup(func() { _ = m.Stop() })
	fails := func(label, want string) error {
		t.Helper()
		if err := m.Preflight(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: check without a load: %v", label, err)
		}
		err := m.Start(context.Background())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: start: %v", label, err)
		}
		if ebpf.LastingStartError(err) {
			t.Fatalf("%s: counted as lasting: %v", label, err)
		}
		t.Logf("%s: %v", label, err)
		return err
	}
	starts := func(label string) {
		t.Helper()
		if err := m.Preflight(); err != nil {
			t.Fatalf("%s: check: %v", label, err)
		}
		if err := m.Start(context.Background()); err != nil {
			t.Fatalf("%s: start: %v", label, err)
		}
		if st := m.Status(); !st.Running || !st.XDPAttached || !st.TCIngress || !st.TCEgress || st.DownReason != "" {
			t.Fatalf("%s: status %+v", label, st)
		}
		if err := m.Stop(); err != nil {
			t.Fatalf("%s: stop: %v", label, err)
		}
	}

	m.SetDown("x", time.Now().Add(time.Minute))
	if st := m.Status(); st.Running || st.Interface != l.name || st.DownReason != "x" || st.NextRetryAt.IsZero() ||
		len(st.CoverageWarnings) != 1 || !strings.HasPrefix(st.CoverageWarnings[0], "kernel firewall is not running: x; next try at ") {
		t.Fatalf("status of a firewall that is down: %+v", st)
	}

	fails("interface not there yet", l.name)
	l.add(1500)
	starts("interface added late")

	remove := l.foreignXDP()
	held := fails("hook held by another program", "program other_xdp (id ")
	if !strings.Contains(held.Error(), fmt.Sprintf("(id %d)", l.xdpProgram(l.name))) {
		t.Fatalf("the error does not name the holder %d: %v", l.xdpProgram(l.name), held)
	}
	remove()
	starts("holder gone")

	// bpffs not mounted yet, on the pin path the agent uses.
	const bpffs = "/sys/fs/bpf"
	if err := unix.Unmount(bpffs, unix.MNT_DETACH); err != nil {
		t.Fatalf("unmount bpffs: %v", err)
	}
	mount := func() {
		if err := unix.Mount("bpf", bpffs, "bpf", 0, ""); err != nil {
			t.Fatalf("mount bpffs: %v", err)
		}
	}
	mounted := false
	t.Cleanup(func() {
		if !mounted {
			mount()
		}
	})
	fails("bpffs not mounted", "bpffs is not mounted on "+bpffs)
	mount()
	mounted = true
	starts("bpffs mounted")

	broken := filepath.Join(t.TempDir(), "broken.o")
	if err := os.WriteFile(broken, []byte("not an object"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := l.cfg
	cfg.XDPObjectPath = broken
	if err := ebpf.NewManager(cfg, nil).Start(context.Background()); err == nil || !ebpf.LastingStartError(err) {
		t.Fatalf("damaged object: %v", err)
	}
	cfg.XDPObjectPath = broken + ".missing"
	if err := ebpf.NewManager(cfg, nil).Preflight(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing object: %v", err)
	}
}

// A hook that is detached from a running firewall is put back alone, and a
// program of somebody else is left where it is.
func TestVMScenarioLostHooks(t *testing.T) {
	l := recoveryScenario(t)
	l.add(1500)
	m := l.start(l.cfg)
	own := l.xdpProgram(l.name)
	tcx := m.Status().TCEgress && len(l.tcFilters(netlink.HANDLE_MIN_EGRESS)) == 0

	repair := func(label string, want ...string) {
		t.Helper()
		got, err := m.Repair()
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s: put back %q, %v; want %q", label, got, err, want)
		}
		if st := m.Status(); !st.Running || !st.XDPAttached || !st.TCIngress || !st.TCEgress {
			t.Fatalf("%s: status %+v", label, st)
		}
	}
	repair("nothing lost")
	ingress := l.tcFilters(netlink.HANDLE_MIN_INGRESS)

	l.detachXDP()
	repair("XDP detached", "XDP")
	if got := l.xdpProgram(l.name); got != own {
		t.Fatalf("XDP program %d, was %d", got, own)
	}
	if got := l.tcFilters(netlink.HANDLE_MIN_INGRESS); !slices.Equal(got, ingress) {
		t.Fatalf("TC ingress changed: %v, was %v", got, ingress)
	}

	// The egress hook alone, then every TC hook.
	egressOff := func() {
		t.Helper()
		if tcx {
			index := uint32(l.link(l.name).Attrs().Index) //nolint:gosec // G115: an interface index
			n := l.detachLinks(func(i *link.Info) bool {
				x := i.TCX()
				return x != nil && x.Ifindex == index && cebpf.AttachType(x.AttachType) == cebpf.AttachTCXEgress
			})
			if n != 1 {
				t.Fatalf("detached %d TCX egress links, want 1", n)
			}
			return
		}
		filters, err := netlink.FilterList(l.link(l.name), netlink.HANDLE_MIN_EGRESS)
		if err != nil || len(filters) != 1 {
			t.Fatalf("egress filters: %v %v", filters, err)
		}
		if err := netlink.FilterDel(filters[0]); err != nil {
			t.Fatal(err)
		}
	}
	egressOff()
	if tcx {
		repair("TC egress detached (TCX)", "TC egress")
	} else {
		repair("TC egress filter removed", "TC egress")
		if got := l.tcFilters(netlink.HANDLE_MIN_INGRESS); !slices.Equal(got, ingress) {
			t.Fatalf("TC ingress changed: %v, was %v", got, ingress)
		}
		clsact := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: l.link(l.name).Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT,
		}}
		if err := netlink.QdiscDel(clsact); err != nil {
			t.Fatal(err)
		}
		repair("clsact removed", "TC ingress", "TC egress")
	}

	// Another program takes the hook while ours is off.
	l.detachXDP()
	remove := l.foreignXDP()
	other := l.xdpProgram(l.name)
	got, err := m.Repair()
	if len(got) != 0 || err == nil || !strings.Contains(err.Error(), fmt.Sprintf("program other_xdp (id %d)", other)) {
		t.Fatalf("held hook: put back %q, %v", got, err)
	}
	t.Logf("held hook: %v", err)
	if now := l.xdpProgram(l.name); now != other {
		t.Fatalf("the other program %d is no longer on the hook (%d)", other, now)
	}
	m.SetDown(err.Error(), time.Now().Add(time.Minute))
	if st := m.Status(); st.Running || st.XDPAttached || !st.TCEgress || st.DownReason == "" {
		t.Fatalf("status with XDP held: %+v", st)
	}
	remove()
	repair("holder gone", "XDP")
	m.SetDown("", time.Time{})

	// XDP is not put back over a policy that would close SSH (port 22 here).
	if err := m.UpdateFullConfig(enforcingConfig()); err != nil {
		t.Fatal(err)
	}
	if err := m.UpdatePortPolicyConfig(ebpf.PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"}); err != nil {
		t.Fatal(err)
	}
	l.detachXDP()
	got, err = m.Repair()
	if len(got) != 0 || err == nil || !strings.Contains(err.Error(), "XDP not put back") {
		t.Fatalf("policy that closes SSH: put back %q, %v", got, err)
	}
	t.Logf("policy that closes SSH: %v", err)
	if l.xdpProgram(l.name) != 0 {
		t.Fatal("XDP is attached over a policy that closes SSH")
	}
	if err := m.ReplacePortPolicies([]ebpf.PortPolicyAPI{allowRule(22, "tcp", "ingress")}); err != nil {
		t.Fatal(err)
	}
	repair("SSH allowed again", "XDP")

	// A renamed interface keeps its hooks.
	renamed := l.name + "x"
	old := l.link(l.name)
	if err := netlink.LinkSetDown(old); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetName(old, renamed); err != nil {
		t.Fatal(err)
	}
	if got, err := m.Repair(); err != nil || len(got) != 0 {
		t.Fatalf("renamed interface: put back %q, %v", got, err)
	}
	if err := netlink.LinkSetName(l.link(renamed), l.name); err != nil {
		t.Fatal(err)
	}

	// An interface that was made again has none of them.
	l.remove()
	if _, err := m.Repair(); !errors.Is(err, ebpf.ErrInterfaceReplaced) {
		t.Fatalf("interface removed: %v", err)
	}
	l.add(1500)
	if _, err := m.Repair(); !errors.Is(err, ebpf.ErrInterfaceReplaced) {
		t.Fatalf("interface made again: %v", err)
	}
	if err := m.Stop(); err != nil {
		t.Logf("stop over a removed interface: %v", err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatalf("start on the new interface: %v", err)
	}
	if l.xdpProgram(l.name) == 0 {
		t.Fatal("XDP is not on the new interface")
	}
}
