package agent

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runHostLog(t *testing.T, cfg HostConfig) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := RunHost(ctx, cfg)
	return buf.String(), err
}

// With nothing enabled the agent starts no component and returns when its
// context ends.
func TestRunHostStartsNothingWhenNothingIsEnabled(t *testing.T) {
	out, err := runHostLog(t, HostConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "local API: off (--listen is empty)") {
		t.Fatalf("log: %q", out)
	}
}

func TestRunHostWarnsAboutHalfConfiguredTransports(t *testing.T) {
	out, err := runHostLog(t, HostConfig{ServerURL: "http://cp.example"})
	if err != nil || !strings.Contains(out, "WARNING: server URL configured but no WAFIO_HOST_KEY set; push disabled") {
		t.Fatalf("err=%v log=%q", err, out)
	}
	out, err = runHostLog(t, HostConfig{GRPCServer: "cp.example:9090"})
	if err != nil || !strings.Contains(out, "WARNING: grpc-server configured but missing grpc-client-cert, grpc-client-key or grpc-ca-cert; gRPC disabled") {
		t.Fatalf("err=%v log=%q", err, out)
	}
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

// The local API answers /healthz without a token, refuses everything else
// without it and stops with the context.
func TestRunHostServesTheLocalAPIUntilTheContextEnds(t *testing.T) {
	addr := freeLoopbackAddr(t)
	tokenFile := filepath.Join(t.TempDir(), "local-api-token")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- RunHost(ctx, HostConfig{ListenAddr: addr, LocalAPITokenFile: tokenFile}) }()

	get := func(path, token string) (int, string) {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		// A new connection per call: a kept-alive one would outlive the closed listener.
		client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	// The token file is synced to disk first, which can take seconds on a busy host.
	deadline := time.Now().Add(30 * time.Second)
	for {
		if status, body := get("/healthz", ""); status == http.StatusOK {
			if body != `{"ok":true}` {
				t.Fatalf("healthz body %q", body)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the local API did not come up")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status, _ := get("/nope", ""); status != http.StatusUnauthorized {
		t.Fatalf("a call without the token: status %d", status)
	}
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := get("/nope", strings.TrimSpace(string(raw))); status != http.StatusNotFound {
		t.Fatalf("an unknown route with the token: status %d", status)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunHost after the context ended: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunHost did not return after the context ended")
	}
	if status, _ := get("/healthz", ""); status != 0 {
		t.Fatalf("the listener still answers after RunHost returned: status %d", status)
	}
}

func TestRunHostReturnsTheListenError(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	cfg := HostConfig{ListenAddr: taken.Addr().String(), LocalAPITokenFile: filepath.Join(t.TempDir(), "local-api-token")}
	done := make(chan error, 1)
	go func() { done <- RunHost(context.Background(), cfg) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("error %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("RunHost did not return the listen error")
	}
}
