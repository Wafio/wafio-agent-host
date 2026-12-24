package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// gateWithDockerd gives the test a gate that has made no lookup yet and asks
// serving whether a dockerd accepts.
func gateWithDockerd(t *testing.T, serving func(string) bool) {
	t.Helper()
	t.Setenv("WAFIO_CONTAINER_SOCKET", "")
	set := func(serving func(string) bool) (prev func(string) bool) {
		dockerd.mu.Lock()
		defer dockerd.mu.Unlock()
		prev = dockerd.serving
		dockerd.serving, dockerd.asked = serving, false
		return prev
	}
	prev := set(serving)
	t.Cleanup(func() { set(prev) })
}

// socketRuntime is a runtime API on a unix socket named docker.sock. It closes
// each connection after its answer, so every request dials.
type socketRuntime struct {
	sock           string
	conns, streams atomic.Int32
	end            chan struct{} // ends one event stream
	second         atomic.Bool   // a second container runs
	die            func()        // stops listening and leaves the socket file
}

func newSocketRuntime(t *testing.T) *socketRuntime {
	t.Helper()
	f := &socketRuntime{sock: filepath.Join(t.TempDir(), "docker.sock"), end: make(chan struct{})}
	ln, err := net.Listen("unix", f.sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				f.conns.Add(1)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/events":
				w.(http.Flusher).Flush()
				f.streams.Add(1)
				select {
				case <-f.end:
				case <-r.Context().Done():
				}
			case r.URL.Path == "/containers/json":
				list := `{"Id":"` + testContainerID + `","Names":["/first"],"Image":"nginx"}`
				if f.second.Load() {
					list += `,{"Id":"` + strings.Repeat("b", 64) + `","Names":["/second"],"Image":"nginx"}`
				}
				_, _ = w.Write([]byte("[" + list + "]"))
			default:
				_, _ = w.Write([]byte(`{}`))
			}
		}),
	}
	srv.SetKeepAlivesEnabled(false)
	f.die = func() {
		ln.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = srv.Close()
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f
}

func waitFor(t *testing.T, within time.Duration, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(within); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
	}
}

// A connection would start a stopped Docker again, so only the first lookup of
// the agent makes one without a dockerd.
func TestStoppedDockerIsNotConnectedTo(t *testing.T) {
	var up atomic.Bool
	gateWithDockerd(t, func(string) bool { return up.Load() })
	f := newSocketRuntime(t)
	e := NewContainerEnricher()
	e.setSocket(f.sock)

	if err := e.refresh(); err != nil {
		t.Fatalf("the first lookup: %v", err)
	}
	before := f.conns.Load()
	for range 3 {
		if err := e.refresh(); !errors.Is(err, errDockerAway) {
			t.Fatalf("a lookup without a dockerd: %v", err)
		}
	}
	if got := f.conns.Load(); got != before {
		t.Errorf("%d connections to a stopped dockerd", got-before)
	}
	if _, _, socket := e.runtime(); socket != f.sock || !e.Available() || e.EnrichByShortID(testContainerID) == nil {
		t.Errorf("while dockerd is away: socket %s, available %t, the known container stays", socket, e.Available())
	}
	// Another enricher of the same process has no first lookup of its own.
	other := NewContainerEnricher()
	other.setSocket(f.sock)
	if _, err := other.listContainers(); !errors.Is(err, errDockerAway) {
		t.Errorf("a second enricher: %v", err)
	}
	up.Store(true)
	if err := e.refresh(); err != nil {
		t.Errorf("a lookup with a dockerd: %v", err)
	}
}

// A dead Docker that left its socket file behind is given up after a while, for
// the next runtime. While something listens on the socket it is waited for.
func TestDeadDockerWithItsSocketFileIsGivenUp(t *testing.T) {
	var up atomic.Bool
	up.Store(true)
	gateWithDockerd(t, func(string) bool { return up.Load() })
	f := newSocketRuntime(t)
	e := NewContainerEnricher()
	e.setSocket(f.sock)
	if err := e.refresh(); err != nil {
		t.Fatal(err)
	}
	up.Store(false)
	longAgo := func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if !e.goneSince.IsZero() {
			e.goneSince = time.Now().Add(-dockerGrace)
		}
	}
	waits := func(when string, want bool) {
		t.Helper()
		longAgo()
		if err := e.refresh(); !errors.Is(err, errDockerAway) {
			t.Fatalf("%s: %v", when, err)
		}
		if e.Available() != want {
			t.Fatalf("%s: the runtime is waited for %t, want %t", when, e.Available(), want)
		}
	}
	waits("stopped, the socket held", true)
	waits("stopped for longer, the socket held", true)
	f.die()
	waits("just gone", true)
	waits("gone for longer", false)
}

// While a dockerd is away the agent makes no connection, and it follows a
// restarted one at once, containers that came up with it included.
func TestRestartedDockerdIsFollowed(t *testing.T) {
	var up atomic.Bool
	up.Store(true)
	gateWithDockerd(t, func(string) bool { return up.Load() })
	f := newSocketRuntime(t)
	e := NewContainerEnricher()
	e.setSocket(f.sock)
	if err := e.refresh(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.watchEvents(ctx)
	}()
	defer func() { cancel(); <-done }()
	waitFor(t, 3*time.Second, "the event stream", func() bool { return f.streams.Load() == 1 })
	time.Sleep(200 * time.Millisecond) // the lookup that follows the stream

	// Each restart is followed as fast as the first: no backoff builds up.
	for restart := range int32(4) {
		up.Store(false) // a stopping dockerd closes its listener first
		f.end <- struct{}{}
		time.Sleep(100 * time.Millisecond)
		before := f.conns.Load()
		time.Sleep(1500 * time.Millisecond)
		if got := f.conns.Load(); got != before {
			t.Fatalf("%d connections while dockerd is away", got-before)
		}
		f.second.Store(true)
		up.Store(true)
		waitFor(t, 2500*time.Millisecond, "the stream of the restarted dockerd", func() bool {
			return f.streams.Load() == restart+2 && e.EnrichByShortID(strings.Repeat("b", 64)) != nil
		})
		time.Sleep(200 * time.Millisecond)
	}
}

func TestStartsDocker(t *testing.T) {
	t.Setenv("WAFIO_CONTAINER_SOCKET", "")
	dir := t.TempDir()
	touch := func(name string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	docker, podman := touch("docker.sock"), touch("podman.sock")
	link := filepath.Join(t.TempDir(), "docker.sock") // as podman-docker installs it
	if err := os.Symlink(podman, link); err != nil {
		t.Fatal(err)
	}
	for socket, want := range map[string]bool{docker: true, podman: false, link: false, filepath.Join(dir, "none", "docker.sock"): false} {
		if got := startsDocker(socket); got != want {
			t.Errorf("startsDocker(%s) = %t, want %t", socket, got, want)
		}
	}
	t.Setenv("WAFIO_CONTAINER_SOCKET", docker)
	if startsDocker(docker) {
		t.Error("a socket the operator named is held back")
	}
}

// Only a dockerd of this system that holds the listening socket serves it. A
// stopping one has closed it, and systemd holds it still.
func TestDockerdServes(t *testing.T) {
	proc, dir := t.TempDir(), t.TempDir()
	sock := filepath.Join(dir, "docker.sock")
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	process := func(pid, comm, pidNS string, fds ...string) {
		t.Helper()
		write(filepath.Join(proc, pid, "comm"), comm+"\n")
		link(pidNS, filepath.Join(proc, pid, "ns", "pid"))
		for i, target := range fds {
			link(target, filepath.Join(proc, pid, "fd", strconv.Itoa(3+i)))
		}
	}
	write(filepath.Join(proc, "net", "unix"), "Num RefCount Protocol Flags Type St Inode Path\n"+
		"0: 00000002 00000000 00010000 0001 01 77 "+sock+"\n"+
		"0: 00000003 00000000 00000000 0001 03 88 "+sock+"\n"+
		"0: 00000002 00000000 00010000 0001 01 99 /run/other.sock\n")
	link("pid:[1]", filepath.Join(proc, "self", "ns", "pid"))
	process("1", "systemd", "pid:[1]", "socket:[77]")
	process("10", "dockerd", "pid:[2]", "socket:[77]")                // a Docker in a container
	process("11", "dockerd", "pid:[1]", "socket:[88]", "socket:[99]") // stopping
	if dockerdServes(proc, sock) {
		t.Error("served with no dockerd of this system on the listening socket")
	}
	process("12", "dockerd", "pid:[1]", "/dev/null", "socket:[55]")
	if dockerdServes(proc, sock) {
		t.Error("served through a socket that listens nowhere")
	}
	// A rootless dockerd made its socket in a network namespace of its own.
	write(filepath.Join(proc, "12", "net", "unix"), "0: 00000002 00000000 00010000 0001 01 55 "+sock+"\n")
	if !dockerdServes(proc, sock) {
		t.Error("not served by the dockerd that listens in its own namespace")
	}
	process("13", "dockerd", "pid:[1]", "socket:[77]")
	if err := os.RemoveAll(filepath.Join(proc, "12")); err != nil {
		t.Fatal(err)
	}
	if !dockerdServes(proc, sock) {
		t.Error("not served by the dockerd that holds the listening socket")
	}
	if dockerdServes(proc, filepath.Join(dir, "gone.sock")) {
		t.Error("a socket that is not there is served")
	}
}
