// Package agentapi is the lab's view of the agent from outside: its local API
// on the loopback listener. Only paths and field names that are part of the
// agent's interface are used, so the same client measures any build of the
// agent.
package agentapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"
)

// Client talks to one agent.
type Client struct {
	API       string // local API base URL, e.g. http://127.0.0.1:18089
	TokenFile string

	mu    sync.Mutex
	token string
	http  http.Client
}

// New returns a client with short request timeouts.
func New(api, tokenFile string) *Client {
	return &Client{API: api, TokenFile: tokenFile, http: http.Client{Timeout: 5 * time.Second}}
}

// FirewallStatus is the part of GET /api/ebpf/status the lab reads. A reply
// that lacks one of its fields is an error: a counter an agent leaves out would
// read as zero loss.
type FirewallStatus struct {
	PerfLost     uint64 `json:"perf_lost_samples"`
	QueueDropped uint64 `json:"queue_dropped"`
}

// TraceStatus is the part of GET /api/ebpf/trace/status the lab reads, with
// the same rule for a missing field.
type TraceStatus struct {
	Probes         int    `json:"probes"`
	EventsTotal    uint64 `json:"events_total"`
	KernelDropped  uint64 `json:"kernel_events_dropped"`
	KernelShed     uint64 `json:"kernel_events_shed"`
	QueueDropped   uint64 `json:"queue_dropped"`
	QueueDepth     int    `json:"queue_depth"`
	DeliveryNoise  uint64 `json:"delivery_lost_noise"`
	DeliveryWatch  uint64 `json:"delivery_lost_watched"`
	DeliverySignif uint64 `json:"delivery_lost_significant"`
	RingMB         int    `json:"ringbuf_size_mb"`
}

// DeliveryLost is the events the agent gave up sending in telemetry batches.
func (s TraceStatus) DeliveryLost() uint64 {
	return s.DeliveryNoise + s.DeliveryWatch + s.DeliverySignif
}

// bearer reads the token file until it holds a token: the agent writes it
// late in its start.
func (c *Client) bearer() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == "" {
		if raw, err := os.ReadFile(c.TokenFile); err == nil {
			c.token = strings.TrimSpace(string(raw))
		}
	}
	return c.token
}

// Healthy reports whether the local API answers /healthz, which needs no token.
func (c *Client) Healthy(ctx context.Context) bool {
	_, err := c.do(ctx, http.MethodGet, c.API+"/healthz", nil)
	return err == nil
}

func (c *Client) do(ctx context.Context, method, url string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if t := c.bearer(); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return out, fmt.Errorf("%s %s: status %d: %.200s", method, url, resp.StatusCode, out)
	}
	return out, nil
}

// getJSON decodes the reply into the struct v and fails naming the first
// field of v the reply does not carry.
func (c *Client) getJSON(ctx context.Context, path string, v any) error {
	out, err := c.do(ctx, http.MethodGet, c.API+path, nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(out, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if name := missingField(out, reflect.TypeOf(v).Elem()); name != "" {
		return fmt.Errorf("%s: the reply has no %q field", path, name)
	}
	return nil
}

// missingField returns the first json field of struct type t that the object
// doc lacks, or "".
func missingField(doc []byte, t reflect.Type) string {
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(doc, &keys)
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if _, ok := keys[name]; !ok {
			return name
		}
	}
	return ""
}

// Firewall reads the firewall status.
func (c *Client) Firewall(ctx context.Context) (FirewallStatus, error) {
	var s FirewallStatus
	return s, c.getJSON(ctx, "/api/ebpf/status", &s)
}

// Trace reads the trace status.
func (c *Client) Trace(ctx context.Context) (TraceStatus, error) {
	var s TraceStatus
	return s, c.getJSON(ctx, "/api/ebpf/trace/status", &s)
}

// Jail asks the agent to jail one address for ttl, as the WAF agent does.
func (c *Client) Jail(ctx context.Context, ip string, ttl time.Duration) error {
	body, err := json.Marshal(map[string]any{
		"origin":  "jail",
		"entries": []map[string]any{{"ip": ip, "ttl_ms": ttl.Milliseconds()}},
	})
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, c.API+"/api/ebpf/blocklist", body)
	return err
}
