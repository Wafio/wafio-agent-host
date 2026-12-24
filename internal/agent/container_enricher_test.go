package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// EnrichByShortID returns ContainerInfo by short container ID (12 hex chars).
func (e *ContainerEnricher) EnrichByShortID(id string) *ContainerInfo {
	if len(id) < 12 {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.byShortID[id[:12]]
}

// fakeDockerRuntime serves the subset of the Docker HTTP API the enricher
// consumes: a streaming /events NDJSON feed and /containers/{id}/json.
func fakeDockerRuntime(t *testing.T, events <-chan string) (*ContainerEnricher, *map[string]bool) {
	t.Helper()
	seenDie := &map[string]bool{}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/events"):
			w.Header().Set("Content-Type", "application/json")
			fl := w.(http.Flusher)
			fl.Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case ev, ok := <-events:
					if !ok {
						return
					}
					w.Write([]byte(ev + "\n"))
					fl.Flush()
				}
			}
		case strings.HasPrefix(r.URL.Path, "/containers/"):
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"Name":"/evil","Config":{"Image":"crypto-miner:latest","Labels":{}},"HostConfig":{"Privileged":true},"State":{"Pid":4242}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() {
		srv.Close()
		ln.Close()
	})

	e := NewContainerEnricher()
	e.setHTTPClient(ln.Addr().String())
	return e, seenDie
}

func (e *ContainerEnricher) setHTTPClient(addr string) {
	e.baseURL = "http://" + addr
	e.socketPath = "tcp"
	e.client = &http.Client{Timeout: 5 * time.Second}
}

func TestContainerEventStreamEnrichAndEvict(t *testing.T) {
	events := make(chan string, 4)
	e, _ := fakeDockerRuntime(t, events)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.watchEvents(ctx)

	events <- `{"Action":"start","Actor":{"ID":"abcdef1234567890"}}`
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if info := e.EnrichByShortID("abcdef1234567890"); info != nil {
			if info.ContainerImage != "crypto-miner:latest" {
				t.Fatalf("image = %q", info.ContainerImage)
			}
			if !info.IsPrivileged {
				t.Fatal("privileged flag lost in event-path enrichment")
			}
			if info.ContainerName != "evil" {
				t.Fatalf("name = %q", info.ContainerName)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if e.EnrichByShortID("abcdef1234567890") == nil {
		t.Fatal("container not enriched from start event within deadline")
	}

	events <- `{"Action":"destroy","Actor":{"ID":"abcdef1234567890"}}`
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if e.EnrichByShortID("abcdef1234567890") == nil {
			return // evicted: success
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("container not evicted after destroy event")
}

func TestDockerEventDecode(t *testing.T) {
	r := bufio.NewReader(strings.NewReader(`{"Action":"start","Actor":{"ID":"abc123"}}` + "\n"))
	dec := json.NewDecoder(r)
	var ev dockerEvent
	if err := dec.Decode(&ev); err != nil {
		t.Fatal(err)
	}
	if ev.Action != "start" || ev.Actor.ID != "abc123" {
		t.Fatalf("decoded %+v", ev)
	}
}

// The last events of a container are read after the runtime dropped it,
// whether an event or a refresh said so.
func TestRemovedContainerStillNamesItsLastEvents(t *testing.T) {
	const cgroupID = 42
	for name, drop := range map[string]func(*ContainerEnricher){
		"event":   func(e *ContainerEnricher) { e.evictContainer(testContainerID) },
		"refresh": func(e *ContainerEnricher) { e.applySnapshot(nil) },
	} {
		e := NewContainerEnricher()
		info := &ContainerInfo{ContainerID: testContainerID, ContainerName: "web", CgroupIDs: []uint64{cgroupID}}
		e.applySnapshot([]*ContainerInfo{info})
		drop(e)
		e.applySnapshot(nil) // the next refresh
		if got, known := e.EnrichCached(cgroupID); got != info || !known {
			t.Errorf("%s: just after the removal: %v, known %t", name, got, known)
		}
		if e.EnrichByShortID(testContainerID) != nil {
			t.Errorf("%s: the removed container is still listed", name)
		}
		e.mu.Lock()
		info.removedAt = time.Now().Add(-removedContainerKept)
		e.mu.Unlock()
		e.applySnapshot(nil)
		if got, _ := e.EnrichCached(cgroupID); got != nil {
			t.Errorf("%s: named after %s", name, removedContainerKept)
		}
	}
}

// The event stream lives longer than the timeout of the runtime requests.
func TestEventStreamOutlivesTheRequestTimeout(t *testing.T) {
	events := make(chan string, 1)
	e, _ := fakeDockerRuntime(t, events)
	e.client.Timeout = 100 * time.Millisecond
	id := testContainerID
	e.applySnapshot([]*ContainerInfo{{ContainerID: id}})
	go func() {
		time.Sleep(400 * time.Millisecond)
		events <- `{"Action":"die","Actor":{"ID":"` + id + `"}}`
		close(events)
	}()
	_ = e.streamEvents(context.Background())
	if got := e.EnrichByShortID(id); got != nil {
		t.Fatalf("the event after the timeout was lost: %+v", got)
	}
}

// Without XDG_RUNTIME_DIR there is no rootless socket to probe.
func TestRootlessSocketNeedsARuntimeDir(t *testing.T) {
	t.Setenv("WAFIO_CONTAINER_SOCKET", "")
	t.Setenv("XDG_RUNTIME_DIR", "")
	if got := containerSocketCandidates(); slices.Contains(got, "/docker.sock") || len(got) != 2 {
		t.Fatalf("candidates %v", got)
	}
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	if got := containerSocketCandidates(); !slices.Contains(got, "/run/user/1000/docker.sock") {
		t.Fatalf("candidates %v", got)
	}
}

// The socket rotates while requests read it (run with -race).
func TestSocketRotationWhileRequestsRun(t *testing.T) {
	t.Setenv("WAFIO_CONTAINER_SOCKET", "")
	e := NewContainerEnricher()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			e.rotateSocket()
		}
	}()
	for range 100 {
		e.runtime()
	}
	<-done
}
