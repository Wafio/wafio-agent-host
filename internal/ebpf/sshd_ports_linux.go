//go:build linux

package ebpf

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// readSSHDPorts looks at the SSH listeners in the agent's network namespace
// (the host's, where XDP sees the traffic). A listener is one that an SSH
// daemon process holds (comm and executable base name), or that PID 1 holds for
// socket activation on a port of socketUnitPorts. The ports of the sockets root
// owns count. When it owns none, those of other users do, beyond loopback when
// there is one (a session's forwarded port listens there), and 22 with them.
// procRoot is where /proc is mounted.
func readSSHDPorts(procRoot string) detectedSSHPorts {
	var found detectedSSHPorts
	procs, err := os.ReadDir(procRoot)
	if err != nil {
		return found
	}
	daemons := make(map[uint64]bool) // socket inodes SSH daemons hold
	for _, p := range procs {
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		dir := filepath.Join(procRoot, p.Name())
		comm, err := os.ReadFile(filepath.Join(dir, "comm"))
		if err != nil {
			continue
		}
		// comm is settable by any process; the executable name is not.
		exe, err := os.Readlink(filepath.Join(dir, "exe"))
		if err != nil || !isSSHDaemon(strings.TrimSpace(string(comm)), exe) {
			continue
		}
		for _, inode := range socketInodes(dir) {
			daemons[inode] = true
		}
	}
	activated := make(map[uint64]bool)
	for _, inode := range socketInodes(filepath.Join(procRoot, "1")) {
		activated[inode] = true
	}
	unitPorts := socketUnitPorts(filepath.Join(procRoot, "1", "root"))
	var rootPorts, outside, loopback []uint16
	rootDaemon := false
	for _, table := range []string{"net/tcp", "net/tcp6"} {
		f, err := os.Open(filepath.Join(procRoot, table))
		if err != nil {
			continue
		}
		for _, l := range parseListeners(f) {
			daemon := daemons[l.inode]
			if daemon {
				found.named = append(found.named, l.port)
			}
			switch {
			case l.uid == 0:
				if daemon || activated[l.inode] && unitPorts[l.port] {
					rootPorts = append(rootPorts, l.port)
					rootDaemon = rootDaemon || daemon
				}
			case daemon && l.loopback:
				loopback = append(loopback, l.port)
			case daemon:
				outside = append(outside, l.port)
			}
		}
		_ = f.Close()
	}
	found.named = sortedUniquePorts(found.named)
	switch {
	case len(rootPorts) > 0 && !rootDaemon:
		// Nothing shows which port the daemon the socket starts is reached on.
		found.socketOnly = true
		found.guard = sortedUniquePorts(append(rootPorts, hostpolicy.DefaultSSHPort))
	case len(rootPorts) > 0:
		found.guard = sortedUniquePorts(rootPorts)
	case len(outside)+len(loopback) > 0:
		if len(outside) == 0 {
			outside = loopback
		}
		found.userOnly = true
		found.guard = sortedUniquePorts(append(outside, hostpolicy.DefaultSSHPort))
	}
	return found
}

// socketInodes returns the inodes of the sockets the process at dir holds.
func socketInodes(dir string) []uint64 {
	fds, err := os.ReadDir(filepath.Join(dir, "fd"))
	if err != nil {
		return nil
	}
	var inodes []uint64
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
		if err != nil {
			continue
		}
		if inode, ok := socketInode(link); ok {
			inodes = append(inodes, inode)
		}
	}
	return inodes
}

// socketUnitPorts returns the ports a socket-activated SSH daemon can be on: 22
// and what the ssh and sshd socket units below root name.
func socketUnitPorts(root string) map[uint16]bool {
	ports := map[uint16]bool{hostpolicy.DefaultSSHPort: true}
	for _, dir := range []string{"etc/systemd/system", "run/systemd/system", "run/systemd/generator", "usr/lib/systemd/system", "lib/systemd/system"} {
		for _, name := range []string{"ssh*.socket", "ssh*.socket.d/*.conf"} {
			files, _ := filepath.Glob(filepath.Join(root, dir, name))
			for _, file := range files {
				data, _ := os.ReadFile(file)
				for line := range strings.Lines(string(data)) {
					key, value, _ := strings.Cut(line, "=")
					if strings.TrimSpace(key) != "ListenStream" {
						continue
					}
					value = strings.TrimSpace(value) // "22", "0.0.0.0:22" or "[::]:22"
					if port, err := strconv.ParseUint(value[strings.LastIndexByte(value, ':')+1:], 10, 16); err == nil {
						ports[uint16(port)] = true
					}
				}
			}
		}
	}
	return ports
}
