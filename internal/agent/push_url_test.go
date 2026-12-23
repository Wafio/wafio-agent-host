package agent

import (
	"context"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

func TestCheckPushURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://wafio.example.com":  true,
		"HTTPS://wafio.example.com":  true,
		"http://127.0.0.1:8080":      true,
		"http://[::1]:8080":          true,
		"http://localhost:8080":      true,
		"http://wafio.example.com":   false,
		"http://192.0.2.10:8080":     false,
		"http://localhost.example":   false,
		"http://127.0.0.1.example":   false,
		"http://user@192.0.2.10":     false,
		"wafio.example.com:8080":     false,
		"ftp://wafio.example.com":    false,
		"http://127.0.0.1@192.0.2.1": false,
	} {
		if err := checkPushURL(raw); (err == nil) != ok {
			t.Errorf("checkPushURL(%q) = %v, want accepted %t", raw, err, ok)
		}
	}
}

// A redirect from https never leaves https; with https required, no redirect
// reaches a URL the push would not start on.
func TestPushRedirects(t *testing.T) {
	request := func(raw string) *http.Request {
		req, err := http.NewRequest(http.MethodPost, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	for _, c := range []struct {
		from, to    string
		require, ok bool
	}{
		{"https://a.example", "https://b.example", false, true},
		{"https://a.example", "http://a.example", false, false},
		{"https://a.example", "http://127.0.0.1", false, false},
		{"http://a.example", "http://b.example", false, true},
		{"http://a.example", "https://a.example", false, true},
		{"http://127.0.0.1", "http://b.example", true, false},
		{"http://127.0.0.1", "http://127.0.0.2", true, true},
	} {
		pc := NewPushClient("", "", nil, nil)
		pc.requireHTTPS = c.require
		err := pc.httpClient.CheckRedirect(request(c.to), []*http.Request{request(c.from)})
		if (err == nil) != c.ok {
			t.Errorf("redirect %s to %s (required %t) = %v", c.from, c.to, c.require, err)
		}
	}
}

// Plain http to a host that is not loopback is pushed to with a warning, and
// not at all when https is required. 0.0.0.0 reaches the local test server and
// is not a loopback address.
func TestPushStartsOnPlainHTTPUnlessHTTPSIsRequired(t *testing.T) {
	t.Setenv("WAFIO_CONTAINER_SOCKET", "/nonexistent.sock")
	var logs lockedBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, required := range []bool{true, false} {
		requests := make(chan struct{}, 64)
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			select {
			case requests <- struct{}{}:
			default:
			}
		}))
		_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		startHostTelemetry(ctx, HostConfig{
			ServerURL: "http://0.0.0.0:" + port, HostKey: "wafh_test", TraceEnabled: true,
			ServerRequireHTTPS: required,
		}, nil, wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil))
		var pushed bool
		select {
		case <-requests:
			pushed = true
		case <-time.After(time.Second):
		}
		cancel()
		srv.Close()
		if pushed == required {
			t.Errorf("https required %t: pushed %t", required, pushed)
		}
	}
	if !strings.Contains(logs.String(), "not encrypted on the way. Use https") || !strings.Contains(logs.String(), "HTTP push disabled") {
		t.Errorf("warnings missing:\n%s", logs.String())
	}
}
