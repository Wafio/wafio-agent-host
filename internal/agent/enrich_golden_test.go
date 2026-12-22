//go:build linux

package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-agent-host/internal/golden"
)

// Three container ids of 64 hex digits.
var (
	idA = strings.Repeat("a1", 32)
	idB = strings.Repeat("b2", 32)
	idC = strings.Repeat("c3", 32)
)

// fakeAPI serves a fixed status and body per path; other paths are 404.
type fakeResponse struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

func fakeAPI(t *testing.T, responses map[string]fakeResponse) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, ok := responses[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(res.Status)
		_, _ = w.Write([]byte(res.Body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

type containerView struct {
	ID         string            `json:"id"`
	Image      string            `json:"image"`
	Name       string            `json:"name"`
	Privileged bool              `json:"privileged"`
	K8sPod     string            `json:"k8s_pod"`
	Namespace  string            `json:"k8s_namespace"`
	Labels     map[string]string `json:"labels"`
}

func viewContainer(c *ContainerInfo) *containerView {
	if c == nil {
		return nil
	}
	return &containerView{c.ContainerID, c.ContainerImage, c.ContainerName, c.IsPrivileged, c.K8sPod, c.K8sNamespace, c.Labels}
}

func dockerEnricher(t *testing.T, responses map[string]fakeResponse) *ContainerEnricher {
	t.Helper()
	srv := fakeAPI(t, responses)
	e := NewContainerEnricher()
	e.baseURL, e.client, e.cgroupFS = srv.URL, srv.Client(), t.TempDir()
	return e
}

func ok(body string) fakeResponse { return fakeResponse{http.StatusOK, body} }

// inspect has no process id, so no cgroup is read from the running host.
func inspect(name, image string, privileged bool, labels string) fakeResponse {
	p := "false"
	if privileged {
		p = "true"
	}
	return ok(`{"Name":"` + name + `","Config":{"Image":"` + image + `","Labels":` + labels + `},"HostConfig":{"Privileged":` + p + `},"State":{"Pid":0}}`)
}

func TestGoldenDockerAnswers(t *testing.T) {
	const podLabels = `{"io.kubernetes.pod.name":"web-1","io.kubernetes.pod.namespace":"shop"}`
	list := `[{"Id":"` + idA + `","Names":["/web","/alias"],"Image":"nginx:1.27","Labels":` + podLabels + `},` +
		`{"Id":"` + idB + `","Names":[],"Image":"busybox","Labels":null}]`
	listInput := map[string]fakeResponse{
		"/containers/json":             ok(list),
		"/containers/" + idA + "/json": inspect("/web", "nginx:1.27", true, podLabels),
		"/containers/" + idB + "/json": {http.StatusInternalServerError, "gone"},
	}
	var cases []golden.Case
	for _, c := range []struct {
		name      string
		responses map[string]fakeResponse
	}{
		{"running containers", listInput},
		{"no containers", map[string]fakeResponse{"/containers/json": ok(`[]`)}},
		{"the runtime answers with an error", map[string]fakeResponse{"/containers/json": {http.StatusForbidden, `[]`}}},
		{"an answer that is not a list", map[string]fakeResponse{"/containers/json": ok(`{}`)}},
	} {
		containers, err := dockerEnricher(t, c.responses).listContainers()
		views := []*containerView{}
		for _, info := range containers {
			views = append(views, viewContainer(info))
		}
		cases = append(cases, golden.Case{Name: c.name, Input: c.responses,
			Expected: map[string]any{"failed": err != nil, "containers": views}})
	}
	golden.Check(t, "enrich", "docker_list", cases)
}

func TestGoldenDockerEvents(t *testing.T) {
	type event struct {
		Action string `json:"action"`
		ID     string `json:"id"`
	}
	path := "/containers/" + idC + "/json"
	started := inspect("/job", "alpine", false, `{}`)
	var cases []golden.Case
	for _, c := range []struct {
		name      string
		responses map[string]fakeResponse
		events    []event
	}{
		{"a start inspects and adds", map[string]fakeResponse{path: started}, []event{{"start", idC}}},
		{"a die removes", map[string]fakeResponse{path: started}, []event{{"start", idC}, {"die", idC}}},
		{"other actions change nothing", map[string]fakeResponse{path: started}, []event{{"start", idC}, {"pause", idC}}},
		{"a container already gone adds nothing", map[string]fakeResponse{}, []event{{"start", idC}}},
		{"an id shorter than twelve is ignored", map[string]fakeResponse{"/containers/c3c3/json": started}, []event{{"start", "c3c3"}}},
	} {
		stream := ""
		for _, ev := range c.events {
			stream += `{"Action":"` + ev.Action + `","Actor":{"ID":"` + ev.ID + `"}}` + "\n"
		}
		c.responses["/events"] = ok(stream)
		e := dockerEnricher(t, c.responses)
		// The stream ends after the last event, which is the error returned.
		_ = e.streamEvents(context.Background())
		cases = append(cases, golden.Case{Name: c.name, Input: map[string]any{"responses": c.responses, "events": c.events},
			Expected: viewContainer(e.EnrichByShortID(idC))})
	}
	golden.Check(t, "enrich", "docker_events", cases)
}

type cgroupTree struct {
	Dirs []string `json:"dirs"`
	// Containers name their runtime cgroup root and the init cgroups.
	Containers []cgroupContainer `json:"containers"`
	Lookups    []string          `json:"lookups"`
}

type cgroupContainer struct {
	ID   string   `json:"id"`
	Root string   `json:"root"`
	Init []string `json:"init"`
}

// attribute returns the container id owning each looked-up cgroup, "" for a
// host process.
func attribute(t *testing.T, in cgroupTree) []string {
	t.Helper()
	root := t.TempDir()
	mkdirs(t, root, in.Dirs...)
	e := NewContainerEnricher()
	e.cgroupFS = root
	var infos []*ContainerInfo
	for _, c := range in.Containers {
		info := &ContainerInfo{ContainerID: c.ID, CgroupRoot: c.Root}
		for _, dir := range c.Init {
			info.CgroupIDs = append(info.CgroupIDs, dirIno(t, filepath.Join(root, dir)))
		}
		infos = append(infos, info)
	}
	e.applySnapshot(infos)
	var owners []string
	for _, path := range in.Lookups {
		owner := ""
		if info := e.Enrich(dirIno(t, filepath.Join(root, path))); info != nil {
			owner = info.ContainerID
		}
		owners = append(owners, owner)
	}
	return owners
}

func TestGoldenCgroupAttribution(t *testing.T) {
	scope := "/system.slice/docker-" + idA + ".scope"
	nested := scope + "/docker/" + idB
	in := cgroupTree{
		Dirs: []string{scope + "/init.scope", scope + "/system.slice/nginx.service", nested + "/child",
			scope + "-evil", "/system.slice/sshd.service"},
		Containers: []cgroupContainer{
			{ID: idA, Root: scope, Init: []string{scope + "/init.scope"}},
			{ID: idB, Root: nested, Init: []string{nested}},
			{ID: idC, Init: []string{"/system.slice/sshd.service"}},
		},
		Lookups: []string{scope, scope + "/init.scope", scope + "/system.slice/nginx.service", nested, nested + "/child",
			scope + "-evil", "/system.slice/sshd.service", "/system.slice"},
	}
	golden.Check(t, "enrich", "cgroup_attribution", []golden.Case{
		{Name: "sub-cgroups, nesting and look-alikes", Input: in, Expected: attribute(t, in)},
	})
}

func TestGoldenCgroupPaths(t *testing.T) {
	type identity struct {
		InitPath    string `json:"init_path"`
		ContainerID string `json:"container_id"`
		InitID      uint64 `json:"init_cgroup_id"`
	}
	var parse, roots []golden.Case
	for _, c := range []struct{ name, content string }{
		{"unified hierarchy", "0::/system.slice/docker-" + idA + ".scope\n"},
		{"hybrid lists v1 first", "12:pids:/docker/x\n1:name=systemd:/docker/x\n0::/docker/x\n"},
		{"removed cgroup", "0::/docker/x (deleted)\n"},
		{"v1 only", "4:memory:/docker/x\n"},
		{"not absolute", "0::docker/x\n"},
		{"empty", ""},
	} {
		parse = append(parse, golden.Case{Name: c.name, Input: c.content, Expected: parseCgroupV2Path(c.content)})
	}
	for _, c := range []struct {
		name string
		in   identity
	}{
		{"docker with systemd", identity{"/system.slice/docker-" + idA + ".scope", idA, 41}},
		{"docker with cgroupfs", identity{"/docker/" + idA, idA, 41}},
		{"podman", identity{"/machine.slice/libpod-" + idA + ".scope/container", idA, 41}},
		{"kubernetes containerd", identity{"/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + idA + ".scope", idA, 41}},
		{"the shallowest component wins", identity{"/docker/" + idA + "/docker/" + idA, idA, 41}},
		{"moved into a host cgroup", identity{"/system.slice/sshd.service", idA, 41}},
		{"short id never names a root", identity{"/docker/" + idA[:12], idA[:12], 41}},
		{"unclean path", identity{"/docker/../docker/" + idA, idA, 41}},
		{"root cgroup", identity{"/", idA, 41}},
		{"init id unknown", identity{"/docker/" + idA, idA, 0}},
	} {
		ids, root := containerCgroupIdentity(c.in.InitPath, c.in.ContainerID, c.in.InitID)
		roots = append(roots, golden.Case{Name: c.name, Input: c.in,
			Expected: map[string]any{"root": root, "cgroup_ids": ids}})
	}
	golden.Check(t, "enrich", "cgroup_parse", parse)
	golden.Check(t, "enrich", "cgroup_identity", roots)
}

func TestGoldenCgroupWalk(t *testing.T) {
	type input struct {
		Dirs   []string          `json:"dirs"`
		Files  []string          `json:"files"`
		Links  map[string]string `json:"symlinks"`
		From   string            `json:"from"`
		Budget int               `json:"budget"`
	}
	tree := input{Dirs: []string{"/c/a/deep", "/c/b", "/outside/d"}, Files: []string{"/c/cgroup.procs"},
		Links: map[string]string{"/c/link": "/outside"}, Budget: 100}
	var cases []golden.Case
	for _, c := range []struct {
		name, from string
		budget     int
	}{
		{"directories only, links not followed", "/c", 100},
		{"the budget cuts the walk, shallow first", "/c", 3},
		{"a missing directory", "/none", 100},
		{"the hierarchy root is never walked", "/", 100},
		{"an unclean path", "/c/../outside", 100},
	} {
		in := tree
		in.From, in.Budget = c.from, c.budget
		root := t.TempDir()
		mkdirs(t, root, in.Dirs...)
		for _, f := range in.Files {
			if err := os.WriteFile(root+f, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for link, target := range in.Links {
			if err := os.Symlink(root+target, root+link); err != nil {
				t.Fatal(err)
			}
		}
		found, truncated := walkCgroupSubtree(root, in.From, in.Budget)
		paths := []string{}
		for _, p := range found {
			paths = append(paths, p)
		}
		slices.Sort(paths)
		cases = append(cases, golden.Case{Name: c.name, Input: in,
			Expected: map[string]any{"paths": paths, "truncated": truncated}})
	}
	golden.Check(t, "enrich", "cgroup_walk", cases)
}

func TestGoldenSocketCandidates(t *testing.T) {
	var cases []golden.Case
	for _, c := range []struct{ name, override, runtimeDir string }{
		{"default order", "", "/run/user/1000"},
		{"override replaces the list", " /run/custom.sock ", "/run/user/1000"},
		{"a blank override is ignored", "  ", "/run/user/1000"},
	} {
		t.Setenv("WAFIO_CONTAINER_SOCKET", c.override)
		t.Setenv("XDG_RUNTIME_DIR", c.runtimeDir)
		cases = append(cases, golden.Case{Name: c.name,
			Input:    map[string]string{"WAFIO_CONTAINER_SOCKET": c.override, "XDG_RUNTIME_DIR": c.runtimeDir},
			Expected: containerSocketCandidates()})
	}
	golden.Check(t, "enrich", "socket_candidates", cases)
}

// podList is a kubelet answer with one pod on two runtimes.
func podList() string {
	return `{"items":[{"metadata":{"name":"web-1","namespace":"shop","uid":"u-1"},` +
		`"spec":{"serviceAccountName":"web","containers":[{"name":"app"}]},` +
		`"status":{"containerStatuses":[{"containerID":"containerd://` + idA + `"},{"containerID":"` + idB + `"},{"containerID":"docker://short"}],` +
		`"initContainerStatuses":[{"containerID":"containerd://` + idC + `"}]}}]}`
}

type podView struct {
	Found          bool   `json:"found"`
	Pod            string `json:"pod"`
	Namespace      string `json:"namespace"`
	ServiceAccount string `json:"service_account"`
	UID            string `json:"uid"`
}

func watcherFor(t *testing.T, res fakeResponse) *K8sWatcher {
	t.Helper()
	srv := fakeAPI(t, map[string]fakeResponse{"/api/v1/pods": res})
	return &K8sWatcher{byContainer: map[string]K8sPodContext{}, baseURL: srv.URL, token: "t", client: srv.Client()}
}

func TestGoldenPodLookup(t *testing.T) {
	lookups := []string{idA, idA[:12], idA[:11], idB, idC, idA[:12] + "-other", "short"}
	var cases []golden.Case
	for _, c := range []struct {
		name  string
		first fakeResponse
		then  *fakeResponse
	}{
		{"pod list", ok(podList()), nil},
		{"a failed list keeps the last one", ok(podList()), &fakeResponse{http.StatusForbidden, "{}"}},
		{"an empty list forgets the pods", ok(podList()), &fakeResponse{http.StatusOK, `{"items":[]}`}},
		{"an answer that does not decode", ok(`{"items":{}}`), nil},
	} {
		w := watcherFor(t, c.first)
		failed := []bool{w.watchPods(context.Background()) != nil}
		if c.then != nil {
			srv := fakeAPI(t, map[string]fakeResponse{"/api/v1/pods": *c.then})
			w.baseURL, w.client = srv.URL, srv.Client()
			failed = append(failed, w.watchPods(context.Background()) != nil)
		}
		var pods []podView
		for _, id := range lookups {
			p, found := w.Lookup(id)
			pods = append(pods, podView{found, p.PodName, p.Namespace, p.ServiceAccount, p.UID})
		}
		cases = append(cases, golden.Case{Name: c.name,
			Input:    map[string]any{"first": c.first, "then": c.then, "lookups": lookups},
			Expected: map[string]any{"failed": failed, "pods": pods}})
	}
	golden.Check(t, "enrich", "pod_lookup", cases)
}

func TestGoldenContainerFields(t *testing.T) {
	watcher := watcherFor(t, ok(podList()))
	if err := watcher.watchPods(context.Background()); err != nil {
		t.Fatal(err)
	}
	docker := &ContainerInfo{ContainerID: idC, ContainerImage: "nginx:1.27", ContainerName: "web",
		IsPrivileged: true, K8sPod: "label-pod", K8sNamespace: "label-ns"}
	known := *docker
	known.ContainerID = idA
	bare := goldenEvent(1, "execve", "process", "sh", 2)
	named := bare
	named.K8sServiceAccount = "kept"
	type input struct {
		PodList   string             `json:"pod_list"`
		Container *containerView     `json:"container"`
		Event     wafebpf.TraceEvent `json:"event"`
	}
	var cases []golden.Case
	for _, c := range []struct {
		name  string
		info  *ContainerInfo
		event wafebpf.TraceEvent
	}{
		{"host process", nil, bare},
		{"labels give the pod when the list has none", docker, bare},
		{"the pod list wins over labels", &known, bare},
		{"a service account already set stays", &known, named},
	} {
		event := c.event
		(&PushClient{k8sWatcher: watcher}).addContainerInfo(&event, c.info)
		cases = append(cases, golden.Case{Name: c.name, Input: input{podList(), viewContainer(c.info), c.event}, Expected: event})
	}
	golden.Check(t, "enrich", "container_fields", cases)
}
