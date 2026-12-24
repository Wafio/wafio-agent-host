package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/agentcore"
)

// ContainerInfo holds metadata about a running container, used to enrich
// eBPF trace events with human-readable container context.
type ContainerInfo struct {
	ContainerID    string            // short container ID (12 chars)
	ContainerImage string            // image:tag
	ContainerName  string            // container name (without leading /)
	IsPrivileged   bool              // container runs --privileged
	K8sPod         string            // kubernetes.io/pod-name label, if present
	K8sNamespace   string            // kubernetes.io/namespace label, if present
	Labels         map[string]string // all container labels
	CgroupIDs      []uint64          // cgroup IDs associated with this container
	// CgroupRoot is the cgroup2 path the runtime created for the container
	// (the component naming its full ID); every cgroup at or below it
	// belongs to the container. "" when the init path names no ID.
	CgroupRoot string
	// removedAt: when the runtime stopped listing the container, zero until
	// then. Written under the enricher's lock.
	removedAt time.Time
}

// ContainerEnricher maintains a live map of running containers, refreshed from
// the Docker or containerd socket every refreshInterval. It provides O(1)
// lookups by cgroup_id (the key available in every eBPF event): the init
// process's cgroups plus every cgroup below the container's runtime cgroup
// (see container_cgroup.go); an unknown ID triggers a rate-limited rescan.
// Past the walk budget an event's own process decides (EnrichProcess).
//
// If the Docker socket is not available (non-containerized host), the enricher
// degrades gracefully: all Enrich calls return nil.
type ContainerEnricher struct {
	mu              sync.RWMutex
	byCgroupID      map[uint64]*ContainerInfo // cgroup_id → container
	byShortID       map[string]*ContainerInfo // short container ID → container
	client          *http.Client
	socketPath      string
	baseURL         string // "http://docker" for the unix socket; overridden in tests
	refreshInterval time.Duration
	available       bool
	served          string // the socket whose list the maps last came from
	// goneSince is when the socket of an away Docker was first found with
	// nothing listening on it, zero otherwise.
	goneSince time.Time

	// Cgroup ancestry. byRoot: CgroupRoot → container; unmatched: IDs a
	// rescan found outside every container, with the time it did. cgroupFS
	// is the cgroup2 mount; walkHook (tests) observes rescans.
	byRoot            map[string]*ContainerInfo
	unmatched         map[uint64]time.Time
	cgroupFS          string
	rescanMu          sync.Mutex // serializes rescans; owns lastRescan
	lastRescan        time.Time
	minRescanInterval time.Duration
	walkHook          func()

	// truncated: a walk hit cgroupWalkBudget, so the maps do not hold every
	// cgroup of the containers. readCgroup is readInitCgroup, replaced in tests.
	truncated  bool
	readCgroup func(pid int) (string, uint64)
}

const (
	defaultDockerSocket   = "/var/run/docker.sock"
	containerReconcileTTL = 30 * time.Second // full refresh while the event stream is healthy
	// removedContainerKept is how long the cgroup IDs of a removed container
	// still name it: its last events are read after the runtime dropped it.
	removedContainerKept = 30 * time.Second
)

// containerSocketCandidates lists Docker-compatible unix sockets in probe
// order. containerd's own socket (/run/containerd/containerd.sock) is NOT
// here: it speaks containerd gRPC, not the Docker HTTP API. A constant
// pointing at it used to suggest a fallback that could never work. Podman and
// rootless Docker ship Docker-compatible endpoints and are probed instead.
// WAFIO_CONTAINER_SOCKET overrides the list entirely.
func containerSocketCandidates() []string {
	if s := strings.TrimSpace(os.Getenv("WAFIO_CONTAINER_SOCKET")); s != "" {
		return []string{s}
	}
	cands := []string{defaultDockerSocket, "/run/podman/podman.sock"}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(dir) {
		cands = append(cands, filepath.Join(dir, "docker.sock")) // rootless docker
	}
	return cands
}

// NewContainerEnricher creates a ContainerEnricher that polls a
// Docker-compatible runtime socket. Call Start(ctx) to begin periodic refresh.
func NewContainerEnricher() *ContainerEnricher {
	e := &ContainerEnricher{
		byCgroupID:        make(map[uint64]*ContainerInfo),
		byShortID:         make(map[string]*ContainerInfo),
		byRoot:            make(map[string]*ContainerInfo),
		unmatched:         make(map[uint64]time.Time),
		cgroupFS:          cgroup2FS(),
		minRescanInterval: defaultMinRescanInterval,
		refreshInterval:   containerReconcileTTL,
		readCgroup:        readInitCgroup,
	}
	e.setSocket(containerSocketCandidates()[0])
	return e
}

func (e *ContainerEnricher) setSocket(socket string) {
	e.socketPath = socket
	e.baseURL = "http://docker"
	e.client = &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				if err := dockerd.mayDial(socket); err != nil {
					return nil, err
				}
				return net.Dial("unix", socket)
			},
		},
	}
}

// rotateSocket advances to the next candidate socket (round-robin). Called on
// refresh failure so a host whose runtime appears later is still discovered.
func (e *ContainerEnricher) rotateSocket() {
	cands := containerSocketCandidates()
	if len(cands) <= 1 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	i := slices.Index(cands, e.socketPath) // -1: start at the first
	for n := 1; n <= len(cands); n++ {
		next := cands[(i+n)%len(cands)]
		if next == e.socketPath {
			return
		}
		// Only to a socket that is there.
		if _, err := os.Stat(next); err == nil {
			e.setSocket(next)
			return
		}
	}
}

// runtime is the client, base URL and path of the current socket; rotateSocket
// swaps them while requests run.
func (e *ContainerEnricher) runtime() (client *http.Client, base, socket string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.client, e.baseURL, e.socketPath
}

// get requests path from the runtime.
func (e *ContainerEnricher) get(path string) (*http.Response, error) {
	client, base, _ := e.runtime()
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	return client.Do(req)
}

// Start keeps the container map fresh: an event stream against the runtime
// socket delivers start/destroy within milliseconds, and a slow
// periodic refresh reconciles anything the stream missed (disconnects,
// runtime restarts). The goroutines exit when ctx is cancelled.
func (e *ContainerEnricher) Start(ctx context.Context) {
	_ = e.refresh()

	go e.watchEvents(ctx)

	go func() {
		ticker := time.NewTicker(e.refreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = e.refresh()
			}
		}
	}()
}

// dockerEvent is a minimal subset of the GET /events NDJSON stream.
type dockerEvent struct {
	Action string `json:"Action"`
	Actor  struct {
		ID string `json:"ID"`
	} `json:"Actor"`
}

// watchEvents consumes the runtime's container event stream, reconnecting
// with backoff until ctx is cancelled. Every reconnect triggers a full
// refresh to repair state missed while disconnected.
func (e *ContainerEnricher) watchEvents(ctx context.Context) {
	var backoff agentcore.ReconnectBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		err := e.streamEvents(ctx) // any end of the stream leads to a reconnect
		if ctx.Err() != nil {
			return
		}
		if !errors.Is(err, errDockerAway) {
			err = e.refresh() // reconcile missed events
		}
		// While dockerd is away, look often: a restarted one is followed at once.
		wait := dockerPoll
		if !errors.Is(err, errDockerAway) {
			wait = backoff.Delay(time.Since(started))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// streamEvents subscribes to container lifecycle events. start/restart are
// enriched immediately (single inspect); die/destroy evict the entry. The
// connection stays open until the runtime or ctx ends.
func (e *ContainerEnricher) streamEvents(ctx context.Context) error {
	current, base, socket := e.runtime()
	req, err := http.NewRequestWithContext(ctx, "GET",
		base+`/events?filters={"type":["container"]}`, nil)
	if err != nil {
		return err
	}
	// The client's Timeout covers reading the body, which here never ends.
	client := &http.Client{Transport: current.Transport}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // read side of the body; a close error changes nothing
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker events API %d", resp.StatusCode)
	}
	if startsDocker(socket) {
		// Containers that came up before this stream did have no event on it.
		_ = e.refresh()
	}

	dec := json.NewDecoder(bufio.NewReader(resp.Body))
	for {
		var ev dockerEvent
		if err := dec.Decode(&ev); err != nil {
			return err // stream ended or malformed: caller reconnects
		}
		switch ev.Action {
		case "start", "restart", "rename":
			e.enrichContainerNow(ev.Actor.ID)
		case "die", "destroy", "stop":
			e.evictContainer(ev.Actor.ID)
		}
	}
}

// dockerInspectFull covers the fields needed to enrich one container from a
// single inspect call (event path).
type dockerInspectFull struct {
	Name   string `json:"Name"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		Privileged bool `json:"Privileged"`
	} `json:"HostConfig"`
	State struct {
		Pid int `json:"Pid"`
	} `json:"State"`
}

// enrichContainerNow upserts one container into the lookup maps right after
// a runtime start/restart event: no waiting for the next poll tick.
func (e *ContainerEnricher) enrichContainerNow(containerID string) {
	resp, err := e.get("/containers/" + containerID + "/json")
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }() // read side of the body; a close error changes nothing
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil || resp.StatusCode != http.StatusOK {
		return
	}
	var ins dockerInspectFull
	if err := json.Unmarshal(body, &ins); err != nil {
		return
	}
	if len(containerID) < 12 {
		return
	}
	info := &ContainerInfo{
		ContainerID:    containerID,
		ContainerImage: ins.Config.Image,
		ContainerName:  strings.TrimPrefix(ins.Name, "/"),
		IsPrivileged:   ins.HostConfig.Privileged,
		Labels:         ins.Config.Labels,
		K8sPod:         ins.Config.Labels["io.kubernetes.pod.name"],
		K8sNamespace:   ins.Config.Labels["io.kubernetes.pod.namespace"],
	}
	if ins.State.Pid > 0 {
		initPath, initID := readInitCgroup(ins.State.Pid)
		info.CgroupIDs, info.CgroupRoot = containerCgroupIdentity(initPath, containerID, initID)
	}
	e.upsertContainer(info)
}

// upsertContainer adds or replaces one container: its init cgroups and the
// cgroups below its runtime root, walked before the lock is taken. A nested
// container already known keeps the cgroups below its own root.
func (e *ContainerEnricher) upsertContainer(info *ContainerInfo) {
	var below map[uint64]*ContainerInfo
	truncated := false
	if info.CgroupRoot != "" {
		e.mu.RLock()
		roots := make(map[string]*ContainerInfo, len(e.byRoot)+1)
		for k, v := range e.byRoot {
			roots[k] = v
		}
		e.mu.RUnlock()
		roots[info.CgroupRoot] = info
		below = make(map[uint64]*ContainerInfo)
		var found map[uint64]string
		found, truncated = walkCgroupSubtree(e.cgroupFS, info.CgroupRoot, cgroupWalkBudget)
		for id, rel := range found {
			if containerForCgroupPath(rel, roots) == info {
				below[id] = info
			}
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.available = true
	e.setTruncatedLocked(e.truncated || truncated)
	if len(info.ContainerID) >= 12 {
		e.byShortID[info.ContainerID[:12]] = info
	}
	if info.CgroupRoot != "" {
		e.byRoot[info.CgroupRoot] = info
	}
	for _, cgroupID := range info.CgroupIDs {
		if cgroupID != 0 {
			e.byCgroupID[cgroupID] = info
		}
	}
	for id := range below {
		e.byCgroupID[id] = info
	}
	clear(e.unmatched)
}

// evictContainer removes a stopped/destroyed container from the lookup maps.
// Its cgroup IDs stay for removedContainerKept (applySnapshot drops them).
func (e *ContainerEnricher) evictContainer(containerID string) {
	if len(containerID) < 12 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	info, ok := e.byShortID[containerID[:12]]
	if !ok {
		return
	}
	info.removedAt = time.Now()
	delete(e.byShortID, containerID[:12])
	if e.byRoot[info.CgroupRoot] == info {
		delete(e.byRoot, info.CgroupRoot)
	}
}

// Enrich returns ContainerInfo for the given cgroup ID, or nil if the event
// is not from a container or the enricher is unavailable.
func (e *ContainerEnricher) Enrich(cgroupID uint64) *ContainerInfo {
	if info, known := e.EnrichCached(cgroupID); known {
		return info
	}
	e.mu.RLock()
	hasRoots := len(e.byRoot) > 0
	e.mu.RUnlock()
	if !hasRoots {
		return nil
	}
	// Possibly a sub-cgroup created since the last walk.
	return e.rescanFor(cgroupID)
}

// EnrichProcess is Enrich for an event of process pid. After a truncated walk
// the process's own cgroup answers for an ID the maps do not hold.
func (e *ContainerEnricher) EnrichProcess(cgroupID uint64, pid uint32) *ContainerInfo {
	if info, known := e.EnrichCached(cgroupID); known {
		return info
	}
	e.mu.RLock()
	truncated := e.truncated
	e.mu.RUnlock()
	if truncated && pid != 0 {
		// The ID must match: the process may have moved, or the PID be reused.
		if dir, id := e.readCgroup(int(pid)); id == cgroupID {
			e.mu.Lock()
			defer e.mu.Unlock()
			info := containerForCgroupPath(dir, e.byRoot)
			if info != nil {
				e.byCgroupID[cgroupID] = info
			} else {
				e.markUnmatchedLocked(cgroupID)
			}
			return info
		}
	}
	return e.Enrich(cgroupID)
}

func (e *ContainerEnricher) markUnmatchedLocked(cgroupID uint64) {
	if len(e.unmatched) >= maxUnmatchedCgroups {
		clear(e.unmatched)
	}
	e.unmatched[cgroupID] = time.Now()
}

func (e *ContainerEnricher) setTruncatedLocked(truncated bool) {
	if truncated && !e.truncated {
		log.Printf("[container] a container has more than %d cgroups: events of the others are attributed through their process, and may show as host after it exits", cgroupWalkBudget)
	}
	e.truncated = truncated
}

// EnrichCached is Enrich from the lookup maps alone: it never walks the
// cgroup tree, so it is cheap enough for the ring readers. known is false when
// the enricher cannot say yet whether a container owns cgroupID: the ID is new
// to it, or no container is known to run and one may start any moment. Only
// Enrich settles that, and info is nil then. A rescan can run before the
// runtime reports a container that has just started, and upsertContainer
// clears its mark: until the mark is older than minRescanInterval it does not
// count as an answer.
func (e *ContainerEnricher) EnrichCached(cgroupID uint64) (info *ContainerInfo, known bool) {
	if cgroupID == 0 {
		return nil, true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.available {
		return nil, true
	}
	info = e.byCgroupID[cgroupID]
	at, unmatched := e.unmatched[cgroupID]
	return info, info != nil || (unmatched && time.Since(at) >= e.minRescanInterval)
}

// Available reports whether Docker/containerd was detected on this host.
func (e *ContainerEnricher) Available() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.available
}

// refresh polls the Docker socket for currently running containers and rebuilds
// the internal lookup maps.
func (e *ContainerEnricher) refresh() error {
	containers, err := e.listContainers()
	if err != nil {
		// Socket dead: mark unavailable and advance to the next candidate so
		// the next tick probes it (runtime may have started or stopped). The
		// dockerd that answered here and is away now is waited for instead,
		// and what is known of its containers stays, unless its socket has been
		// left with nothing listening.
		away := errors.Is(err, errDockerAway)
		_, _, socket := e.runtime()
		gone := away && !listenedOn("/proc", socket)
		e.mu.Lock()
		switch {
		case !gone:
			e.goneSince = time.Time{}
		case e.goneSince.IsZero():
			e.goneSince = time.Now()
		}
		wait := away && e.served == e.socketPath && (!gone || time.Since(e.goneSince) < dockerGrace)
		if !wait {
			e.available = false
		}
		e.mu.Unlock()
		if !wait {
			e.rotateSocket()
		}
		return err
	}

	e.applySnapshot(containers)
	return nil
}

// applySnapshot replaces the lookup maps with a full container list: init
// cgroup IDs, runtime cgroup roots, and every cgroup below a root.
func (e *ContainerEnricher) applySnapshot(containers []*ContainerInfo) {
	newByCgroup := make(map[uint64]*ContainerInfo, len(containers))
	newByShortID := make(map[string]*ContainerInfo, len(containers))
	newByRoot := make(map[string]*ContainerInfo, len(containers))

	for _, info := range containers {
		key := info.ContainerID
		if len(key) >= 12 {
			newByShortID[key[:12]] = info
		}
		for _, cgroupID := range info.CgroupIDs {
			if cgroupID != 0 {
				newByCgroup[cgroupID] = info
			}
		}
		if info.CgroupRoot != "" {
			newByRoot[info.CgroupRoot] = info
		}
	}
	found, truncated := e.walkRoots(newByRoot)
	for id, owner := range found {
		if _, exists := newByCgroup[id]; !exists {
			newByCgroup[id] = owner
		}
	}

	e.mu.Lock()
	now := time.Now()
	for id, old := range e.byCgroupID {
		if _, listed := newByCgroup[id]; listed {
			continue
		}
		if old.removedAt.IsZero() {
			old.removedAt = now
		}
		if now.Sub(old.removedAt) < removedContainerKept {
			newByCgroup[id] = old
		}
	}
	e.byCgroupID = newByCgroup
	e.byShortID = newByShortID
	e.byRoot = newByRoot
	e.unmatched = make(map[uint64]time.Time)
	e.available = true
	e.served = e.socketPath
	e.setTruncatedLocked(truncated)
	e.mu.Unlock()
}

// dockerContainer is a minimal subset of GET /containers/json response.
type dockerContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	Labels map[string]string `json:"Labels"`
	// HostConfig is used to check if container is privileged (requires inspect)
}

func (e *ContainerEnricher) listContainers() ([]*ContainerInfo, error) {
	resp, err := e.get("/containers/json?all=false")
	if err != nil {
		return nil, fmt.Errorf("docker socket: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // read side of the body; a close error changes nothing

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("docker API %d: %s", resp.StatusCode, string(body))
	}

	var raw []dockerContainer
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode containers: %w", err)
	}

	result := make([]*ContainerInfo, 0, len(raw))
	for _, c := range raw {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		info := &ContainerInfo{
			ContainerID:    c.ID,
			ContainerImage: c.Image,
			ContainerName:  name,
			Labels:         c.Labels,
			K8sPod:         c.Labels["io.kubernetes.pod.name"],
			K8sNamespace:   c.Labels["io.kubernetes.pod.namespace"],
		}
		// Attempt to get privileged status and cgroup info from container inspect.
		info.CgroupIDs, info.CgroupRoot = e.inspectCgroup(c.ID)
		info.IsPrivileged = e.inspectIsPrivileged(c.ID)
		result = append(result, info)
	}
	return result, nil
}

// dockerInspect is a minimal subset of the /containers/{id}/json response.
type dockerInspect struct {
	HostConfig struct {
		Privileged bool `json:"Privileged"`
	} `json:"HostConfig"`
	// cgroupID must be derived from /proc/<pid>/cgroup: Docker API doesn't expose it directly.
	// We use the container's first process PID if available.
	State struct {
		Pid int `json:"Pid"`
	} `json:"State"`
}

// inspectIsPrivileged checks if a container is running with --privileged.
func (e *ContainerEnricher) inspectIsPrivileged(containerID string) bool {
	resp, err := e.get("/containers/" + containerID + "/json")
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }() // read side of the body; a close error changes nothing
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return false
	}
	var info dockerInspect
	if err := json.Unmarshal(body, &info); err != nil {
		return false
	}
	return info.HostConfig.Privileged
}

// inspectCgroup reads /proc/<pid>/cgroup for the container's init PID to
// extract cgroup IDs and the container's runtime cgroup root. This is
// the only reliable way to correlate eBPF cgroup_id with Docker containers
// since the Docker API doesn't expose cgroup IDs directly.
func (e *ContainerEnricher) inspectCgroup(containerID string) ([]uint64, string) {
	resp, err := e.get("/containers/" + containerID + "/json")
	if err != nil {
		return nil, ""
	}
	defer func() { _ = resp.Body.Close() }() // read side of the body; a close error changes nothing
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, ""
	}
	var info dockerInspect
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, ""
	}

	if info.State.Pid <= 0 {
		return nil, ""
	}

	// The kernel cgroup_id in eBPF is the cgroupfs inode of the directory
	// named in /proc/<pid>/cgroup; mapped only when that path names the
	// container.
	initPath, initID := readInitCgroup(info.State.Pid)
	return containerCgroupIdentity(initPath, containerID, initID)
}
