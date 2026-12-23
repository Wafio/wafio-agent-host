package ebpf

import (
	"bufio"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// SSH listener detection for the firewall lockout guard: ingress
// Deny All must keep an ALLOW rule for the port the SSH daemon (OpenSSH
// sshd or dropbear) actually listens on, not just 22. The ports also travel
// in HostInfo (ssh_ports) so the control plane applies the same guard before
// it stores a desired state. Not detected: a daemon in another PID namespace:
// the guard then assumes 22 and says so (SSH_PORT_ASSUMED).

const sshdPortsTTL = time.Minute

// detectedSSHPorts is what one look at the listeners found.
type detectedSSHPorts struct {
	// guard: the ports the lockout check takes, any one of them.
	guard []uint16
	// named: every port a process named as an SSH daemon listens on, whoever
	// runs it.
	named []uint16
	// socketOnly: root's ports are those of a systemd socket that no SSH
	// daemon holds, and guard has 22 besides them.
	socketOnly bool
	// userOnly: root owns no SSH listener, guard has the ports of the other
	// users' daemons, and 22 may still be the one in use.
	userOnly bool
}

var sshdPortsCache struct {
	mu    sync.Mutex
	at    time.Time
	found detectedSSHPorts
}

// lookUpSSHPorts reads the listeners; replaced in tests.
var lookUpSSHPorts = func() detectedSSHPorts { return readSSHDPorts("/proc") }

// ForgetSSHPorts drops the cached listeners, so that the check of a change
// reads them as they are now.
func ForgetSSHPorts() {
	sshdPortsCache.mu.Lock()
	defer sshdPortsCache.mu.Unlock()
	sshdPortsCache.at = time.Time{}
}

func sshPorts() detectedSSHPorts {
	sshdPortsCache.mu.Lock()
	defer sshdPortsCache.mu.Unlock()
	if sshdPortsCache.at.IsZero() || time.Since(sshdPortsCache.at) >= sshdPortsTTL {
		sshdPortsCache.found = lookUpSSHPorts()
		sshdPortsCache.at = time.Now()
	}
	found := sshdPortsCache.found
	found.guard, found.named = slices.Clone(found.guard), slices.Clone(found.named)
	return found
}

// DetectSSHDPorts returns the TCP ports the SSH daemon listens on (sorted,
// unique), cached for a minute: those of sockets root owns or, when it owns
// none, those of other users, and 22 besides a systemd socket no daemon holds.
// Nil when none was found or the platform cannot tell; the guard then falls
// back to 22.
func DetectSSHDPorts() []uint16 { return sshPorts().guard }

// NamedSSHPorts returns every TCP port a process named sshd or dropbear listens
// on, whoever runs it: what a saved policy is checked against before the host
// is left without a firewall.
func NamedSSHPorts() []uint16 { return sshPorts().named }

// ValidateHostFirewall is the lockout guard of the control plane and the local
// API, with a warning about 22 where what listens does not say enough.
func ValidateHostFirewall(in FirewallSafetyInput, exemptions bool) ([]FirewallWarning, error) {
	warnings, err := hostpolicy.ValidateHostFirewall(in, exemptions)
	if err != nil {
		return warnings, err
	}
	found := sshPorts()
	if !(found.socketOnly || found.userOnly) || !slices.Equal(in.SSHPorts, found.guard) {
		return warnings, nil
	}
	return append(warnings, assumedPort(in, exemptions, found.socketOnly)...), nil
}

// assumedPort is the warning for a state that passes the guard only by the 22
// added beside a systemd socket, or that closes 22 while only other users'
// daemons listen.
func assumedPort(in FirewallSafetyInput, exemptions, socketOnly bool) []FirewallWarning {
	passes := func(ports []uint16) bool {
		in.SSHPorts = ports
		_, err := hostpolicy.ValidateHostFirewall(in, exemptions)
		return err == nil
	}
	var message string
	if socketOnly {
		listed := slices.DeleteFunc(slices.Clone(in.SSHPorts), func(p uint16) bool { return p == hostpolicy.DefaultSSHPort })
		if len(listed) == 0 || passes(listed) {
			return nil
		}
		message = "A systemd socket listens for SSH and no SSH daemon runs, so the lockout check also takes 22/tcp. " +
			"Make sure the port you administer the host on is allowed."
	} else {
		if passes([]uint16{hostpolicy.DefaultSSHPort}) {
			return nil
		}
		message = "No SSH daemon of root listens, only one of another user, and this state closes 22/tcp. " +
			"If you administer the host on 22, allow it."
	}
	return []FirewallWarning{{Code: hostpolicy.WarnSSHPortAssumed, Message: message}}
}

// sshDaemons are the process names (comm and executable base-name prefix)
// whose listening sockets count as SSH.
var sshDaemons = []string{"sshd", "dropbear"}

func isSSHDaemon(comm, exe string) bool {
	base := filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	for _, name := range sshDaemons {
		if comm == name && strings.HasPrefix(base, name) {
			return true
		}
	}
	return false
}

// listener is a LISTEN socket of a /proc/net/tcp table.
type listener struct {
	inode    uint64
	port     uint16
	uid      uint32 // owner of the socket
	loopback bool
}

// parseListeners reads /proc/net/tcp or /proc/net/tcp6 content and returns its
// LISTEN sockets.
func parseListeners(r io.Reader) []listener {
	var listeners []listener
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first { // header line
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		// sl local rem st tx:rx tr:when retrnsmt uid timeout inode ...
		if len(f) < 10 || f[3] != "0A" { // 0A = TCP_LISTEN
			continue
		}
		inode, err := strconv.ParseUint(f[9], 10, 64)
		if err != nil {
			continue
		}
		addr, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil || port == 0 {
			continue
		}
		uid, err := strconv.ParseUint(f[7], 10, 32)
		if err != nil {
			continue
		}
		listeners = append(listeners, listener{inode: inode, port: uint16(port), uid: uint32(uid), loopback: loopbackHex(addr)})
	}
	return listeners
}

// loopbackHex reports whether the address of a /proc/net/tcp or tcp6 line is a
// loopback one. The kernel prints it in words of host byte order, little endian
// on amd64 and arm64.
func loopbackHex(addr string) bool {
	if addr == "00000000000000000000000001000000" { // ::1
		return true
	}
	v4 := len(addr) == 8 || (len(addr) == 32 && strings.HasPrefix(addr, "0000000000000000FFFF0000"))
	return v4 && strings.HasSuffix(addr, "7F")
}

// socketInode parses a /proc/<pid>/fd link target "socket:[12345]".
func socketInode(link string) (uint64, bool) {
	rest, ok := strings.CutPrefix(link, "socket:[")
	if !ok {
		return 0, false
	}
	num, ok := strings.CutSuffix(rest, "]")
	if !ok {
		return 0, false
	}
	inode, err := strconv.ParseUint(num, 10, 64)
	return inode, err == nil
}

// sortedUniquePorts sorts and de-duplicates ports; nil for an empty input.
func sortedUniquePorts(ports []uint16) []uint16 {
	if len(ports) == 0 {
		return nil
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}
