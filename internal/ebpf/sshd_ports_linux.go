//go:build linux

package ebpf

import (
	"cmp"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// maxOtherSSHPorts bounds the ports that listeners of other users than root add
// to the lockout check.
const maxOtherSSHPorts = 4

// readSSHDPorts returns the TCP ports of the SSH listeners in the agent's
// network namespace (the host's, where XDP sees the traffic). A listener is one
// that an SSH daemon process holds (comm and executable base name), or that PID 1
// holds for socket activation on a port of socketUnitPorts. The ports of the
// sockets root owns count. When it owns none, those of other users do, beyond
// loopback when there is one (a session's forwarded port listens there), at most
// maxOtherSSHPorts, those of the oldest processes first. procRoot is where /proc
// is mounted.
func readSSHDPorts(procRoot string) []uint16 {
	procs, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	daemons := make(map[uint64]uint64) // socket inode: start of its oldest holder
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
		start, _ := startTicksAt(dir)
		for _, inode := range socketInodes(dir) {
			if old, seen := daemons[inode]; !seen || start < old {
				daemons[inode] = start
			}
		}
	}
	activated := make(map[uint64]bool)
	for _, inode := range socketInodes(filepath.Join(procRoot, "1")) {
		activated[inode] = true
	}
	unitPorts := socketUnitPorts(filepath.Join(procRoot, "1", "root"))
	var rootPorts []uint16
	// Other users' ports, each with the start of its oldest holder.
	outside, loopback := make(map[uint16]uint64), make(map[uint16]uint64)
	for _, table := range []string{"net/tcp", "net/tcp6"} {
		f, err := os.Open(filepath.Join(procRoot, table))
		if err != nil {
			continue
		}
		for _, l := range parseListeners(f) {
			start, daemon := daemons[l.inode]
			switch {
			case l.uid == 0:
				if daemon || activated[l.inode] && unitPorts[l.port] {
					rootPorts = append(rootPorts, l.port)
				}
			case daemon:
				others := outside
				if l.loopback {
					others = loopback
				}
				if old, seen := others[l.port]; !seen || start < old {
					others[l.port] = start
				}
			}
		}
		_ = f.Close()
	}
	if len(rootPorts) > 0 {
		return sortedUniquePorts(rootPorts)
	}
	others := outside
	if len(others) == 0 {
		others = loopback
	}
	oldest := slices.SortedFunc(maps.Keys(others), func(a, b uint16) int {
		return cmp.Or(cmp.Compare(others[a], others[b]), cmp.Compare(a, b))
	})
	return sortedUniquePorts(oldest[:min(len(oldest), maxOtherSSHPorts)])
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
