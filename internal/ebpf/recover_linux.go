//go:build linux

package ebpf

// What lets a firewall that did not start, or lost a hook, come back without a
// restart of the agent.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ErrInterfaceReplaced: the interface the hooks were on is gone or was made
// again, so nothing can be put back and the firewall has to stop and start.
var ErrInterfaceReplaced = errors.New("the interface is gone or was made again")

// objectError is a Start failure of the eBPF objects themselves.
type objectError struct{ error }

func (e objectError) Unwrap() error { return e.error }

// LastingStartError reports a Start failure that the next try will most likely
// repeat: the objects do not load here, or the kernel or driver cannot do what
// was asked. Short memory, a taken hook or a pin of another layout pass.
func LastingStartError(err error) bool {
	is := func(target error) bool { return errors.Is(err, target) }
	if slices.ContainsFunc([]error{unix.ENOMEM, unix.ENOSPC, unix.EAGAIN, unix.EBUSY, unix.EEXIST, ebpf.ErrMapIncompatible}, is) {
		return false
	}
	var object objectError
	const kernelNotSupported = unix.Errno(524) // ENOTSUPP
	// ERANGE and EINVAL: a driver refuses the MTU or the mode that was asked for.
	return errors.As(err, &object) ||
		slices.ContainsFunc([]error{unix.EOPNOTSUPP, unix.ENOENT, unix.ERANGE, unix.EINVAL, kernelNotSupported}, is)
}

// ErrNotRunning: the firewall did not start or has stopped.
var ErrNotRunning = errNotRunning

// linkByName asks for one interface; net.InterfaceByName reads them all.
func linkByName(name string) (*netlink.LinkAttrs, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", name, err)
	}
	return l.Attrs(), nil
}

// interfaceReplaced reports that the interface of the firewall is gone, or that
// its name is another one's by now. A renamed interface keeps its index and its
// hooks.
func (m *Manager) interfaceReplaced() bool {
	var notFound netlink.LinkNotFoundError
	if _, err := netlink.LinkByIndex(m.ifIndex); errors.As(err, &notFound) {
		return true
	}
	iface, err := linkByName(m.cfg.Interface)
	return err == nil && iface.Index != m.ifIndex
}

// orReplaced is err of an attach, or ErrInterfaceReplaced when the interface
// went away under it: the kernel answers EINVAL then, which would count as
// lasting.
func (m *Manager) orReplaced(err error) error {
	if err != nil && m.interfaceReplaced() {
		return fmt.Errorf("%w (%v)", ErrInterfaceReplaced, err)
	}
	return err
}

// Preflight is what can be checked about a Start without loading anything.
func (m *Manager) Preflight() error {
	iface, err := linkByName(m.cfg.Interface)
	if err != nil {
		return err
	}
	for _, path := range []string{m.cfg.XDPObjectPath, m.cfg.TCObjectPath} {
		if info, err := os.Stat(path); err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		} else if info.Size() == 0 {
			return fmt.Errorf("parse %s: the file is empty", path)
		}
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return fmt.Errorf("the kernel has no BTF: %w", err)
	}
	if err := m.makePinDir(); err != nil {
		return err
	}
	if holder := xdpHolder(iface.Index); holder != "" {
		return fmt.Errorf("XDP on %s is held by %s", iface.Name, holder)
	}
	return nil
}

// makePinDir creates the pin directory, which under /sys/fs/bpf works only once
// bpffs is mounted there.
func (m *Manager) makePinDir() error {
	err := os.MkdirAll(m.cfg.PinPath, 0o700)
	if err == nil {
		return nil
	}
	if why := checkBPFFS(m.cfg.PinPath); why != nil {
		return why
	}
	return fmt.Errorf("create pin path %s: %w", m.cfg.PinPath, err)
}

// checkBPFFS says that the pin directory cannot be made because bpffs is not
// mounted.
func checkBPFFS(pinPath string) error {
	dir := filepath.Dir(pinPath)
	var fs unix.Statfs_t
	for {
		err := unix.Statfs(dir, &fs)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.ENOENT) || dir == filepath.Dir(dir) {
			return fmt.Errorf("pin path %s: %w", pinPath, err)
		}
		dir = filepath.Dir(dir)
	}
	if int64(fs.Type) != int64(unix.BPF_FS_MAGIC) {
		return fmt.Errorf("bpffs is not mounted on %s", dir)
	}
	return nil
}

// xdpHolder names the XDP program on the interface, "" without one.
func xdpHolder(index int) string {
	l, err := netlink.LinkByIndex(index)
	if err != nil {
		return ""
	}
	xdp := l.Attrs().Xdp
	if xdp == nil || !xdp.Attached {
		return ""
	}
	name := "another program"
	if prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(xdp.ProgId)); err == nil {
		if info, err := prog.Info(); err == nil && info.Name != "" {
			name = "program " + info.Name
		}
		_ = prog.Close() // only its name was wanted
	}
	return fmt.Sprintf("%s (id %d)", name, xdp.ProgId)
}

// linkDetached reports a link that the kernel took off its interface. A link
// that cannot be asked counts as attached.
func linkDetached(l link.Link) bool {
	if l == nil {
		return false
	}
	info, err := l.Info()
	if err != nil {
		return false
	}
	if x := info.XDP(); x != nil {
		return x.Ifindex == 0
	}
	if t := info.TCX(); t != nil {
		return t.Ifindex == 0
	}
	return false
}

const (
	hookTCIngress = "TC ingress"
	hookTCEgress  = "TC egress"
)

// missingHooksLocked lists the hooks without a program of this firewall.
func (m *Manager) missingHooksLocked() (missing []string) {
	if m.xdpLink == nil {
		missing = append(missing, HookXDP)
	}
	for _, hook := range m.tcHooks() {
		if *hook.link == nil && (m.legacyTC == nil || !m.legacyTC.holds(hook.parent)) {
			missing = append(missing, hook.title)
		}
	}
	return missing
}

// LostHooks drops what is left of the hooks that were detached from the running
// firewall and lists them.
func (m *Manager) LostHooks() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return nil, ErrNotRunning
	}
	if m.interfaceReplaced() {
		return nil, ErrInterfaceReplaced
	}
	if linkDetached(m.xdpLink) {
		_ = m.xdpLink.Close() // already off the interface
		m.xdpLink, m.xdpLost = nil, true
	}
	for _, hook := range m.tcHooks() {
		if linkDetached(*hook.link) {
			_ = (*hook.link).Close() // already off the interface
			*hook.link = nil
		}
		if m.legacyTC != nil {
			m.legacyTC.forgetGone(hook.parent)
		}
	}
	return m.missingHooksLocked(), nil
}

// Repair puts back the hooks of the running firewall that were detached, but for
// those in skip, and leaves the others as they are. A program of somebody else on a hook stays:
// the error names it. XDP goes back only when the policy in the maps passes the
// SSH lockout check that a saved policy passes at start. restored names the
// hooks it put back.
func (m *Manager) Repair(skip ...string) (restored []string, err error) {
	missing, err := m.LostHooks()
	missing = slices.DeleteFunc(missing, func(hook string) bool { return slices.Contains(skip, hook) })
	if err != nil || len(missing) == 0 {
		return nil, err
	}
	var refusal error
	if slices.Contains(missing, HookXDP) {
		if err := m.checkPolicyInForce(); err != nil {
			refusal = fmt.Errorf("XDP not put back on %s: %w", m.InterfaceName(), err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	if refusal != nil {
		errs = append(errs, refusal)
	} else if m.xdpLink == nil && slices.Contains(missing, HookXDP) {
		errs = append(errs, m.attachXDP())
	}
	errs = append(errs, m.attachTC(skip...))
	still := m.missingHooksLocked()
	for _, hook := range missing {
		if !slices.Contains(still, hook) {
			restored = append(restored, hook)
		}
	}
	return restored, errors.Join(errs...)
}

// checkPolicyInForce is the SSH lockout check a saved policy passes at start,
// run on the policy in the maps.
func (m *Manager) checkPolicyInForce() error {
	ForgetSSHPorts()
	in, _, err := liveSafetyInput(m, localFirewallChange{})
	if err != nil {
		return err
	}
	m.mu.RLock()
	exemptions := m.lockoutExemptions
	m.mu.RUnlock()
	if _, err = ValidateHostFirewall(in, exemptions); err == nil {
		return nil
	}
	// As for a saved policy: it was in force, so a port that a process named
	// sshd listens on is enough.
	in.SSHPorts = NamedSSHPorts()
	_, err = ValidateHostFirewall(in, exemptions)
	return err
}
