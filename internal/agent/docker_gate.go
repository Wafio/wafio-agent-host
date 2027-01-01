package agent

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// A connection to the socket of a stopped Docker starts it again where systemd
// holds that socket (docker.socket). After the first lookup of this process,
// which connects whatever runs, the agent connects to Docker's socket only
// while a dockerd accepts on it.

// dockerPoll is how often the agent looks for the dockerd it waits for.
const dockerPoll = time.Second

// dockerGrace is how long a Docker whose socket nothing listens on is waited
// for: it is restarting, or it is dead and left its socket file behind.
const dockerGrace = 10 * time.Second

var errDockerAway = errors.New("dockerd is stopped or stopping: not connecting, a connection would start it")

// dockerGate is one for the process: a control plane stream may build an
// enricher of its own each time it connects.
type dockerGate struct {
	mu      sync.Mutex
	serving func(socket string) bool // a dockerd accepts on socket
	asked   bool                     // the first lookup was made
}

var dockerd = &dockerGate{serving: func(socket string) bool { return dockerdServes("/proc", socket) }}

// mayDial says whether the runtime socket may be connected to now.
func (g *dockerGate) mayDial(socket string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	first := !g.asked
	g.asked = true
	if first || !startsDocker(socket) || g.serving(socket) {
		return nil
	}
	return errDockerAway
}

// startsDocker reports whether a connection to socket can start Docker: it
// leads to Docker's own socket, not to Podman's under Docker's name, and the
// operator did not name a socket.
func startsDocker(socket string) bool {
	if strings.TrimSpace(os.Getenv("WAFIO_CONTAINER_SOCKET")) != "" {
		return false
	}
	target, err := filepath.EvalSymlinks(socket)
	return err == nil && filepath.Base(target) == "docker.sock"
}

// dockerdServes reports whether a dockerd holds the socket that listens at
// path. A stopping one has closed it while its process still runs, and systemd
// keeps listening: a connection made then starts the next one. A dockerd in a
// container has a PID namespace of its own and does not count.
func dockerdServes(procRoot, path string) bool {
	file, err := os.Stat(path)
	if err != nil {
		return false
	}
	// A socket is listed in the network namespace it was made in: systemd's for
	// one it passes to dockerd, dockerd's own (rootless) otherwise.
	outside := listeningSockets(filepath.Join(procRoot, "net", "unix"), file)
	own, _ := os.Readlink(filepath.Join(procRoot, "self", "ns", "pid"))
	entries, _ := os.ReadDir(procRoot) // none read reads as no dockerd
	for _, ent := range entries {
		if _, err := strconv.Atoi(ent.Name()); err != nil {
			continue
		}
		dir := filepath.Join(procRoot, ent.Name())
		if comm, err := wafebpf.ReadProcessFile(filepath.Join(dir, "comm")); err != nil || string(comm) != "dockerd\n" {
			continue
		}
		if ns, err := os.Readlink(filepath.Join(dir, "ns", "pid")); err == nil && own != "" && ns != own {
			continue
		}
		listening := listeningSockets(filepath.Join(dir, "net", "unix"), file)
		maps.Copy(listening, outside)
		fds, _ := os.ReadDir(filepath.Join(dir, "fd"))
		for _, fd := range fds {
			if link, err := os.Readlink(filepath.Join(dir, "fd", fd.Name())); err == nil && listening[link] {
				return true
			}
		}
	}
	return false
}

// listenedOn reports whether anything listens on the socket at path: dockerd,
// or systemd for a Docker that it starts on a connection.
func listenedOn(procRoot, path string) bool {
	file, err := os.Stat(path)
	return err == nil && len(listeningSockets(filepath.Join(procRoot, "net", "unix"), file)) > 0
}

// listeningSockets are the fd link texts of the sockets that the unix socket
// table lists as listening on the file.
func listeningSockets(table string, file os.FileInfo) map[string]bool {
	found := map[string]bool{}
	data, err := wafebpf.ReadProcessFile(table)
	if err != nil {
		return found
	}
	for line := range strings.Lines(string(data)) {
		// Num RefCount Protocol Flags Type St Inode Path; 00010000 listens.
		f := strings.Fields(line)
		if len(f) != 8 || f[3] != "00010000" {
			continue
		}
		if bound, err := os.Stat(f[7]); err == nil && os.SameFile(bound, file) {
			found["socket:["+f[6]+"]"] = true
		}
	}
	return found
}
