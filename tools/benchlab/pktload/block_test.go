package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/benchlab/cpadmin"
)

func fakeAdmin(t *testing.T, body string) *cpadmin.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return cpadmin.New(srv.URL)
}

// The control plane path is timed from the fake's own stamp, not from the lab's
// request to it.
func TestCPBlockerStartsAtTheControlPlanesStamp(t *testing.T) {
	cp := fakeAdmin(t, `{"sent_ns":42,"command_id":"c"}`)
	h, err := cpBlocker(cp)(context.Background(), []string{"198.18.0.1"})
	if err != nil || h.startNs != 42 || h.callNs <= 0 {
		t.Fatalf("hand-over %+v, error %v", h, err)
	}
}

func TestCPBlockerNeedsAStamp(t *testing.T) {
	cp := fakeAdmin(t, `{"sent_ns":0,"command_id":"c"}`)
	if _, err := cpBlocker(cp)(context.Background(), []string{"198.18.0.1"}); err == nil {
		t.Fatal("a push with no stamp was accepted")
	}
}
