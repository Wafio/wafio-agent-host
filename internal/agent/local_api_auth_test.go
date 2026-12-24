package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
)

const testAgentToken = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

// lockedBuffer is a log sink safe to read while server goroutines write.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// hostAgentHandler builds the host agent's local handler exactly as RunHost
// wires it: every sub-handler carries the token and the whole mux is wrapped.
func hostAgentHandler(token string) fasthttp.RequestHandler {
	ebpfHTTP := &wafebpf.FastHTTPHandler{AuthToken: token}
	traceHTTP := &wafebpf.TraceFastHTTPHandler{AuthToken: token}
	sseHTTP := &wafebpf.SSEHandler{AuthToken: token}
	return withLocalAPIAuth(token, "", "", agentHandler(ebpfHTTP, traceHTTP, sseHTTP))
}

func serveAgent(t *testing.T, h fasthttp.RequestHandler) func(method, path, auth string, body ...string) (int, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &fasthttp.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return func(method, path, auth string, body ...string) (int, string) {
		req := fasthttp.AcquireRequest()
		resp := fasthttp.AcquireResponse()
		defer fasthttp.ReleaseRequest(req)
		defer fasthttp.ReleaseResponse(resp)
		req.Header.SetMethod(method)
		req.SetRequestURI("http://" + ln.Addr().String() + path)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		req.SetBodyString(strings.Join(body, ""))
		if err := fasthttp.DoTimeout(req, resp, 2*time.Second); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode(), string(resp.Body())
	}
}

// /healthz stays open; every other local route (eBPF, trace, SSE,
// unknown paths) needs the token. The routes the host agent no longer serves
// (analyze, /internal/config, /internal/telemetry) are unknown paths: 401
// without the token, 404 with it.
func TestLocalAPIHealthzStaysOpen(t *testing.T) {
	do := serveAgent(t, hostAgentHandler(testAgentToken))

	if code, _ := do("GET", "/healthz", ""); code != fasthttp.StatusOK {
		t.Fatalf("/healthz without token = %d, want 200", code)
	}
	if code, _ := do("GET", "/healthz", "Bearer wrong"); code != fasthttp.StatusOK {
		t.Fatalf("/healthz with wrong token = %d, want 200", code)
	}

	gated := []struct{ method, path string }{
		{"GET", "/internal/config"},
		{"GET", "/internal/telemetry"},
		{"GET", "/api/ebpf/status"},
		{"PUT", "/api/ebpf/config"},
		{"GET", "/api/ebpf/trace/events"},
		{"DELETE", "/api/ebpf/trace/enforcement-log"},
		{"GET", "/api/ebpf/stream"},
		{"POST", "/v1/analyze"},
		{"GET", "/v1/analyze-nginx"},
		{"GET", "/healthz/../internal/config"},
		{"GET", "/nope"},
	}
	for _, r := range gated {
		code, body := do(r.method, r.path, "")
		if code != fasthttp.StatusUnauthorized {
			t.Errorf("%s %s without token = %d, want 401", r.method, r.path, code)
		}
		if strings.Contains(body, testAgentToken) {
			t.Errorf("%s %s leaked the token in the body", r.method, r.path)
		}
	}
	for _, r := range []struct{ method, path string }{
		{"GET", "/internal/config"},
		{"GET", "/internal/telemetry"},
		{"POST", "/v1/analyze"},
		{"GET", "/v1/analyze-nginx"},
	} {
		if code, _ := do(r.method, r.path, "Bearer "+testAgentToken); code != fasthttp.StatusNotFound {
			t.Errorf("%s %s with token = %d, want 404: the host agent no longer serves it", r.method, r.path, code)
		}
	}
}

// Each local mutation is logged (method, path, outcome) never the token.
func TestLocalAPIMutationsLoggedWithoutToken(t *testing.T) {
	var buf lockedBuffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	do := serveAgent(t, hostAgentHandler(testAgentToken))
	do("DELETE", "/api/ebpf/trace/enforcement-log", "Bearer "+testAgentToken[:10])
	do("PUT", "/api/ebpf/config", "Bearer "+testAgentToken)
	do("GET", "/api/ebpf/status", "Bearer "+testAgentToken)

	out := buf.String()
	if !strings.Contains(out, `refused DELETE "/api/ebpf/trace/enforcement-log"`) {
		t.Errorf("refused mutation not logged: %q", out)
	}
	if !strings.Contains(out, `local API: PUT "/api/ebpf/config"`) {
		t.Errorf("accepted mutation not logged: %q", out)
	}
	if strings.Contains(out, "/api/ebpf/status") {
		t.Errorf("reads must not be logged as mutations: %q", out)
	}
	if strings.Contains(out, testAgentToken) || strings.Contains(out, testAgentToken[:10]) {
		t.Error("log output contains token material")
	}
}

// The host agent gets a fresh token at every start when it serves the local
// listener, whether or not eBPF or tracing started. No listener,
// nothing to gate.
func TestLocalAPITokenFor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "host-agent.token")
	listen := HostConfig{ListenAddr: "127.0.0.1:18089", LocalAPITokenFile: path}
	tok, err := localAPITokenFor(listen)
	if err != nil || len(tok) != 64 {
		t.Fatalf("token = %q, err = %v; want 64 hex chars", tok, err)
	}
	onDisk, err := agentcore.ReadLocalAPIToken(path)
	if err != nil || onDisk != tok {
		t.Fatalf("token file = %q (%v), want the served token", onDisk, err)
	}
	tok2, _ := localAPITokenFor(listen)
	if tok2 == tok {
		t.Fatal("each start must generate a new token")
	}

	// --listen "": nothing to gate, no file.
	if tok, err := localAPITokenFor(HostConfig{}); tok != "" || err != nil {
		t.Fatalf("no listener: token = %q, err = %v; want none", tok, err)
	}

	if got := localAPITokenPath(HostConfig{}); got != ownTokenFile {
		t.Errorf("default = %q, want %q", got, ownTokenFile)
	}
	if got := localAPITokenPath(HostConfig{LocalAPITokenFile: "/x"}); got != "/x" {
		t.Errorf("explicit file = %q", got)
	}

	// Unwritable path: the API stays gated by an in-memory token nobody has.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := agentcore.WriteLocalAPIToken(blocker, "x", ""); err != nil {
		t.Fatal(err)
	}
	tok, err = localAPITokenFor(HostConfig{ListenAddr: "127.0.0.1:18089", LocalAPITokenFile: filepath.Join(blocker, "sub", "t")})
	if err != nil || tok == "" {
		t.Fatalf("unwritable path: token = %q, err = %v; want in-memory token", tok, err)
	}
}

// An empty token (none could be generated) refuses everything except
// /healthz: the gate fails closed.
func TestLocalAPIEmptyTokenFailsClosed(t *testing.T) {
	do := serveAgent(t, withLocalAPIAuth("", "", "", agentHandler(nil, nil, &wafebpf.SSEHandler{})))
	for _, auth := range []string{"", "Bearer ", "Bearer x"} {
		if code, _ := do("GET", "/api/ebpf/status", auth); code != fasthttp.StatusUnauthorized {
			t.Errorf("/api/ebpf/status auth=%q with empty token = %d, want 401", auth, code)
		}
	}
	if code, _ := do("GET", "/healthz", ""); code != fasthttp.StatusOK {
		t.Errorf("/healthz = %d", code)
	}
}

// The jail token opens one call: one address with a TTL into the jail.
func TestJailTokenAuthorizesOnlyTheJailPush(t *testing.T) {
	const jail = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ebpfHTTP := &wafebpf.FastHTTPHandler{AuthToken: testAgentToken}
	traceHTTP := &wafebpf.TraceFastHTTPHandler{AuthToken: testAgentToken}
	sseHTTP := &wafebpf.SSEHandler{AuthToken: testAgentToken}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &fasthttp.Server{Handler: withLocalAPIAuth(testAgentToken, jail, "", agentHandler(ebpfHTTP, traceHTTP, sseHTTP))}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	call := func(method, path, token, body string) int {
		req := fasthttp.AcquireRequest()
		resp := fasthttp.AcquireResponse()
		defer fasthttp.ReleaseRequest(req)
		defer fasthttp.ReleaseResponse(resp)
		req.Header.SetMethod(method)
		req.SetRequestURI("http://" + ln.Addr().String() + path)
		req.Header.Set("Authorization", "Bearer "+token)
		req.SetBodyString(body)
		if err := fasthttp.DoTimeout(req, resp, 2*time.Second); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode()
	}
	const push = `{"entries":[{"ip":"203.0.113.7","ttl_ms":60000}],"origin":"jail"}`
	// No dataplane here: a request that passes the gate answers 503.
	for _, token := range []string{jail, testAgentToken} {
		if code := call("POST", "/api/ebpf/blocklist", token, push); code != fasthttp.StatusServiceUnavailable {
			t.Fatalf("jail push = %d, want it at the handler", code)
		}
	}
	for name, body := range map[string]string{
		"two addresses":  `{"entries":[{"ip":"203.0.113.7","ttl_ms":1},{"ip":"203.0.113.8","ttl_ms":1}],"origin":"jail"}`,
		"no TTL":         `{"entries":[{"ip":"203.0.113.7"}],"origin":"jail"}`,
		"not the jail":   `{"entries":[{"ip":"203.0.113.7","ttl_ms":1}]}`,
		"a range":        `{"entries":[{"ip":"203.0.113.0/24","ttl_ms":1}],"origin":"jail"}`,
		"another field":  `{"entries":[{"ip":"203.0.113.7","ttl_ms":1,"ports":[]}],"origin":"jail"}`,
		"not a document": `x`,
	} {
		if code := call("POST", "/api/ebpf/blocklist", jail, body); code != fasthttp.StatusUnauthorized {
			t.Errorf("%s = %d, want 401", name, code)
		}
	}
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/ebpf/blocklist"}, {"DELETE", "/api/ebpf/blocklist"}, {"POST", "/api/ebpf/allowlist"},
		{"PUT", "/api/ebpf/config"}, {"GET", "/api/ebpf/stream"}, {"DELETE", "/api/ebpf/trace/enforcement-log"},
	} {
		if code := call(c.method, c.path, jail, push); code != fasthttp.StatusUnauthorized {
			t.Errorf("%s %s with the jail token = %d, want 401", c.method, c.path, code)
		}
	}
}

// The jail token goes to the group that reads the full one, or to its own.
func TestLocalJailTokenFor(t *testing.T) {
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skip("no name for the test's group")
	}
	dir := t.TempDir()
	cfg := HostConfig{ListenAddr: "127.0.0.1:18089", LocalAPITokenFile: filepath.Join(dir, "host-agent.token")}
	if tok := localJailTokenFor(cfg); tok != "" {
		t.Fatalf("no group to read it, token %q", tok)
	}
	for name, edit := range map[string]func(*HostConfig){
		"group of the full token": func(c *HostConfig) { c.LocalAPITokenGroup = g.Name },
		"own group":               func(c *HostConfig) { c.LocalAPIJailTokenGroup = g.Name },
	} {
		c := cfg
		edit(&c)
		full, err := localAPITokenFor(c)
		if err != nil {
			t.Fatal(err)
		}
		jail := localJailTokenFor(c)
		path := filepath.Join(dir, "host-agent-jail.token")
		got, err := agentcore.ReadLocalAPIToken(path)
		if err != nil || got != jail || jail == full {
			t.Fatalf("%s: jail file %q (%v), token %q, full %q", name, got, err, jail, full)
		}
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != 0o640 {
			t.Fatalf("%s: jail file mode %v (%v)", name, fi.Mode(), err)
		}
		if c.LocalAPITokenGroup == "" {
			if fi, err := os.Stat(c.LocalAPITokenFile); err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("%s: full token mode %v (%v), want root only", name, fi.Mode(), err)
			}
		}
	}
}

// Only the holder of the full token is read past a few KiB.
func TestLocalAPIBodyLimit(t *testing.T) {
	addr := freeLoopbackAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listeners, err := buildListeners(HostConfig{ListenAddr: addr})
	if err != nil {
		t.Fatal(err)
	}
	defer closeListeners(listeners)
	startLocalAPI(ctx, HostConfig{ListenAddr: addr}, listeners, testAgentToken, "", nil, nil, make(chan error, 1))
	post := func(token string, size int) int {
		req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/nope", strings.NewReader(strings.Repeat("a", size)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Do(req)
		if err != nil {
			return 0
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}
	if code := post(testAgentToken, 1<<20); code != http.StatusNotFound {
		t.Fatalf("1 MiB with the token = %d, want the handler's 404", code)
	}
	if code := post("wrong", 100); code != http.StatusUnauthorized {
		t.Fatalf("small body without the token = %d, want 401", code)
	}
	if code := post("wrong", 64<<10); code == http.StatusUnauthorized || code == http.StatusNotFound {
		t.Fatalf("64 KiB without the token was read in full (status %d)", code)
	}
}

// The handler reads a jail push as it was checked, not as it was sent.
func TestJailPushBodyIsRewritten(t *testing.T) {
	const jail = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var got string
	h := withLocalAPIAuth(testAgentToken, jail, "", func(ctx *fasthttp.RequestCtx) { got = string(ctx.PostBody()) })
	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(fasthttp.MethodPost)
	ctx.Request.SetRequestURI("/api/ebpf/blocklist")
	ctx.Request.Header.Set("Authorization", "Bearer "+jail)
	ctx.Request.SetBodyString(`{ "ORIGIN":"jail", "entries":[{"IP":"203.0.113.7","ttl_ms":60000}] }`)
	h(&ctx)
	if want := `{"entries":[{"ip":"203.0.113.7","ttl_ms":60000}],"origin":"jail"}`; got != want {
		t.Fatalf("handler read %q, want %q", got, want)
	}
}

// Idle connections past the limit make way: the operator, /healthz and the jail
// push still get an answer, and a connection that showed the token stays open.
func TestLocalAPIAnswersPastTheConnectionLimit(t *testing.T) {
	const jail = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var logs lockedBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	addr := freeLoopbackAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listeners, err := buildListeners(HostConfig{ListenAddr: addr})
	if err != nil {
		t.Fatal(err)
	}
	defer closeListeners(listeners)
	startLocalAPI(ctx, HostConfig{ListenAddr: addr}, listeners, testAgentToken, jail, nil, nil, make(chan error, 1))

	// call reports the status and whether an open connection served it.
	call := func(client *http.Client, method, path, token, body string) (int, bool) {
		var reused bool
		trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), method, "http://"+addr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, reused
	}
	kept := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	fresh := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	defer kept.CloseIdleConnections()
	if code, _ := call(kept, http.MethodGet, "/nope", testAgentToken, ""); code != http.StatusNotFound {
		t.Fatalf("operator before = %d", code)
	}

	idle := make([]net.Conn, 1100)
	for i := range idle {
		if idle[i], err = net.Dial("tcp", addr); err != nil {
			t.Fatal(err)
		}
		defer func(c net.Conn) { _ = c.Close() }(idle[i])
		if i%2 == 0 { // half a request: the headers never end
			if _, err := idle[i].Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n")); err != nil {
				t.Fatal(err)
			}
		}
	}

	if code, _ := call(fresh, http.MethodGet, "/nope", testAgentToken, ""); code != http.StatusNotFound {
		t.Fatalf("operator = %d, want the handler's 404", code)
	}
	if code, _ := call(fresh, http.MethodGet, "/healthz", "", ""); code != http.StatusOK {
		t.Fatalf("/healthz = %d", code)
	}
	// No dataplane here: past the gate the jail push finds no route.
	const push = `{"entries":[{"ip":"203.0.113.7","ttl_ms":60000}],"origin":"jail"}`
	if code, _ := call(fresh, http.MethodPost, "/api/ebpf/blocklist", jail, push); code != http.StatusNotFound {
		t.Fatalf("jail push = %d, want the handler's 404", code)
	}
	if code, reused := call(kept, http.MethodGet, "/nope", testAgentToken, ""); code != http.StatusNotFound || !reused {
		t.Fatalf("kept connection: status %d, reused %t", code, reused)
	}

	closed := func(c net.Conn) bool {
		if err := c.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		_, err := c.Read(make([]byte, 1))
		var timeout net.Error
		return !errors.As(err, &timeout) || !timeout.Timeout()
	}
	n := 0
	for _, c := range idle {
		if closed(c) {
			n++
		}
	}
	if !closed(idle[0]) || closed(idle[len(idle)-1]) || n < len(idle)-localAPIMaxConnections {
		t.Fatalf("%d of %d idle connections closed, want the oldest ones", n, len(idle))
	}
	// Only this server's lines: the log is global, and an earlier test's server
	// may still be writing to it.
	if strings.Contains(logs.String(), `error when serving connection "`+addr+`"`) {
		t.Fatalf("closed connections are logged:\n%.400s", logs.String())
	}
}

// testTokenFiles points the two default token files below a test directory.
func testTokenFiles(t *testing.T) (own, shared, group string) {
	t.Helper()
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Skip("no name for the test's group")
	}
	prevOwn, prevShared, prevGroup := ownTokenFile, sharedTokenFile, installerTokenGroup
	t.Cleanup(func() { ownTokenFile, sharedTokenFile, installerTokenGroup = prevOwn, prevShared, prevGroup })
	dir := t.TempDir()
	ownTokenFile = filepath.Join(dir, "wafio-host-agent", "host-agent.token")
	sharedTokenFile = filepath.Join(dir, "wafio", "host-agent.token")
	installerTokenGroup = g.Name
	return ownTokenFile, sharedTokenFile, g.Name
}

const testJailPush = `{"entries":[{"ip":"203.0.113.7","ttl_ms":60000}],"origin":"jail"}`

// noDataplane is the host agent's handler without eBPF: 503 means a request
// got past the token check.
func noDataplane(full string) fasthttp.RequestHandler {
	return agentHandler(&wafebpf.FastHTTPHandler{AuthToken: full}, &wafebpf.TraceFastHTTPHandler{AuthToken: full}, &wafebpf.SSEHandler{AuthToken: full})
}

// By default the full token is root's alone and the jail-push token is where
// the WAF agent reads. What an operator set by hand stays as it was set.
func TestTokenLayout(t *testing.T) {
	for name, c := range map[string]struct {
		envGroup, jailGroup, installer string // "me": the test's group
		byFlag, handFile, atShared     bool
		split, warns                   bool
		fullMode, jailMode             os.FileMode // 0: no jail token
	}{
		"nothing set":                    {split: true, fullMode: 0o600, jailMode: 0o600},
		"the installers' line":           {envGroup: "me", split: true, fullMode: 0o600, jailMode: 0o640},
		"a jail group":                   {jailGroup: "me", split: true, fullMode: 0o600, jailMode: 0o640},
		"another group":                  {envGroup: "me", installer: "another", warns: true, fullMode: 0o640, jailMode: 0o640},
		"the group flag":                 {envGroup: "me", byFlag: true, warns: true, fullMode: 0o640, jailMode: 0o640},
		"a token file":                   {envGroup: "me", handFile: true, warns: true, fullMode: 0o640, jailMode: 0o640},
		"a token file without a group":   {handFile: true, fullMode: 0o600},
		"a token file at the shared one": {envGroup: "me", atShared: true, warns: true, fullMode: 0o640, jailMode: 0o640},
	} {
		t.Run(name, func(t *testing.T) {
			own, shared, me := testTokenFiles(t)
			resolve := strings.NewReplacer("me", me).Replace
			cfg := HostConfig{
				ListenAddr: "127.0.0.1:18089", LocalAPITokenGroup: resolve(c.envGroup),
				LocalAPIJailTokenGroup: resolve(c.jailGroup), LocalAPITokenGroupByFlag: c.byFlag,
			}
			if c.installer != "" {
				installerTokenGroup = c.installer
			}
			fullPath := shared
			switch {
			case c.handFile:
				cfg.LocalAPITokenFile = filepath.Join(t.TempDir(), "host-agent.token")
				fullPath = cfg.LocalAPITokenFile
			case c.atShared:
				cfg.LocalAPITokenFile = shared
			case c.split:
				fullPath = own
			}
			// systemd makes the unit's run directory 0755.
			if err := os.MkdirAll(filepath.Dir(own), 0o755); err != nil {
				t.Fatal(err)
			}
			var logs lockedBuffer
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })

			full, err := localAPITokenFor(cfg)
			if err != nil {
				t.Fatal(err)
			}
			jail := localJailTokenFor(cfg)
			check := func(path, want string, mode os.FileMode) {
				t.Helper()
				got, err := agentcore.ReadLocalAPIToken(path)
				fi, statErr := os.Stat(path)
				if err != nil || statErr != nil || got != want || fi.Mode().Perm() != mode {
					t.Fatalf("%s: %q (%v, %v), want %q with mode %v", path, got, err, statErr, want, mode)
				}
			}
			if got := localAPITokenPath(cfg); got != fullPath {
				t.Fatalf("full token path %q, want %q", got, fullPath)
			}
			check(fullPath, full, c.fullMode)
			jailPath := filepath.Join(filepath.Dir(fullPath), jailTokenName)
			if c.split {
				jailPath = shared
				if fi, err := os.Stat(filepath.Dir(own)); err != nil || fi.Mode().Perm() != 0o700 {
					t.Fatalf("own run directory: %v (%v), want 0700", fi.Mode(), err)
				}
			} else if _, err := os.Stat(own); !os.IsNotExist(err) {
				t.Fatalf("set by hand, yet a token at %s (%v)", own, err)
			}
			switch {
			case c.jailMode == 0:
				if _, err := os.Stat(jailPath); jail != "" || !os.IsNotExist(err) {
					t.Fatalf("jail token %q written without a group (%v)", jail, err)
				}
			case jail == full:
				t.Fatal("the jail token is the full one")
			default:
				check(jailPath, jail, c.jailMode)
			}
			if got := strings.Contains(logs.String(), "can read the full local API token"); got != c.warns {
				t.Errorf("warning logged %t, want %t: %s", got, c.warns, logs.String())
			}

			// The WAF agent sends its push with what it reads at the shared path,
			// or at the token file both were told to use.
			read := shared
			if c.handFile {
				read = fullPath
			}
			waf, err := agentcore.ReadLocalAPIToken(read)
			if err != nil {
				t.Fatal(err)
			}
			do := serveAgent(t, withLocalAPIAuth(full, jail, fullPath, noDataplane(full)))
			if code, body := do("POST", "/api/ebpf/blocklist", "Bearer "+waf, testJailPush); code != fasthttp.StatusServiceUnavailable {
				t.Fatalf("jail push with the token at %s = %d %s", read, code, body)
			}
			want := fasthttp.StatusServiceUnavailable
			if c.split {
				want = fasthttp.StatusUnauthorized
			}
			if code, _ := do("GET", "/api/ebpf/blocklist", "Bearer "+waf); code != want {
				t.Fatalf("reading the blocklist with that token = %d, want %d", code, want)
			}
		})
	}
}

// The jail token on another route gets a 401 that names the file of the full
// token, never a token. Its refused reads are logged once a minute.
func TestJailTokenRefusal(t *testing.T) {
	const jail = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const path = "/run/wafio-host-agent/host-agent.token"
	var logs lockedBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	do := serveAgent(t, withLocalAPIAuth(testAgentToken, jail, path, noDataplane(testAgentToken)))
	for range 3 {
		code, body := do("GET", "/api/ebpf/status", "Bearer "+jail)
		if code != fasthttp.StatusUnauthorized || !strings.Contains(body, path) || strings.Contains(body, jail) || strings.Contains(body, testAgentToken) {
			t.Fatalf("read with the jail token = %d %s", code, body)
		}
	}
	for range 2 {
		if code, _ := do("DELETE", "/api/ebpf/blocklist", "Bearer "+jail); code != fasthttp.StatusUnauthorized {
			t.Fatalf("write with the jail token = %d", code)
		}
	}
	if _, body := do("GET", "/api/ebpf/status", "Bearer wrong"); body != `{"error":"unauthorized"}` {
		t.Errorf("an unknown token is told %s", body)
	}
	out := logs.String()
	if r, w := strings.Count(out, "refused GET"), strings.Count(out, "refused DELETE"); r != 1 || w != 2 {
		t.Errorf("%d refused reads and %d refused writes logged, want 1 and 2:\n%s", r, w, out)
	}
	if strings.Contains(out, jail) || strings.Contains(out, testAgentToken) {
		t.Error("log output contains a token")
	}
}

// An agent that cannot listen writes no token file: a second one started by hand
// leaves the running agent's files alone.
func TestRunHostThatCannotListenWritesNoToken(t *testing.T) {
	own, shared, _ := testTokenFiles(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if _, err := runHostLog(t, HostConfig{ListenAddr: ln.Addr().String()}); err == nil {
		t.Fatal("the agent ran on an address that is taken")
	}
	for _, path := range []string{own, shared} {
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s was written (%v)", path, err)
		}
	}
}

// The handlers can tell a push that the jail token let in.
func TestJailTokenPushIsMarked(t *testing.T) {
	const full, jail = "full-token", "jail-token"
	var marked bool
	h := withLocalAPIAuth(full, jail, "/run/x", func(ctx *fasthttp.RequestCtx) { marked = wafebpf.JailTokenPush(ctx) })
	for token, want := range map[string]bool{jail: true, full: false} {
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetMethod(fasthttp.MethodPost)
		ctx.Request.SetRequestURI("/api/ebpf/blocklist")
		ctx.Request.Header.Set(fasthttp.HeaderAuthorization, "Bearer "+token)
		ctx.Request.SetBodyString(testJailPush)
		marked = !want
		h(&ctx)
		if marked != want {
			t.Errorf("push with %s: marked %v, want %v", token, marked, want)
		}
	}
}
