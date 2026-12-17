package agentapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serve(t *testing.T, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, "")
}

// An agent that names a counter differently, or leaves it out, must not read as
// a run with no loss.
func TestStatusNamesTheMissingField(t *testing.T) {
	c := serve(t, `{"probes":3,"events_total":10,"kernel_events_dropped":0,"queue_dropped":0,"queue_depth":0,
		"delivery_lost_noise":0,"delivery_lost_watched":0,"delivery_lost_significant":0,"ringbuf_size_mb":4}`)
	_, err := c.Trace(context.Background())
	if err == nil || !strings.Contains(err.Error(), `"kernel_events_shed"`) {
		t.Fatalf("error = %v, want one naming kernel_events_shed", err)
	}
}

func TestStatusWithAllFields(t *testing.T) {
	c := serve(t, `{"perf_lost_samples":2,"queue_dropped":7,"running":true}`)
	s, err := c.Firewall(context.Background())
	if err != nil || s.PerfLost != 2 || s.QueueDropped != 7 {
		t.Fatalf("status %+v, error %v", s, err)
	}
}
