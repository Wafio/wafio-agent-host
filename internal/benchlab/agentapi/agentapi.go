// Package agentapi is the lab's view of the agent from outside: the local API
// on its loopback listener and the optional metrics listener. Only paths and
// field names that are part of the agent's interface are used, so the same
// client measures any build of the agent.
package agentapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Client talks to one agent.
type Client struct {
	API       string // local API base URL, e.g. http://127.0.0.1:18089
	Metrics   string // metrics listener base URL, empty when off
	TokenFile string

	mu    sync.Mutex
	token string
	http  http.Client
}

// New returns a client with short request timeouts.
func New(api, metrics, tokenFile string) *Client {
	return &Client{API: api, Metrics: metrics, TokenFile: tokenFile, http: http.Client{Timeout: 5 * time.Second}}
}

// FirewallStatus is the part of GET /api/ebpf/status the lab reads.
type FirewallStatus struct {
	Running        bool   `json:"running"`
	XDPAttached    bool   `json:"xdp_attached"`
	TCIngress      bool   `json:"tc_ingress_attached"`
	TCEgress       bool   `json:"tc_egress_attached"`
	PerfLost       uint64 `json:"perf_lost_samples"`
	QueueDropped   uint64 `json:"queue_dropped"`
	DecodeFailures uint64 `json:"decode_failures"`
}

// Attached reports XDP and both TC hooks in place.
func (s FirewallStatus) Attached() bool {
	return s.Running && s.XDPAttached && s.TCIngress && s.TCEgress
}

// TraceStatus is the part of GET /api/ebpf/trace/status the lab reads.
type TraceStatus struct {
	Running        bool   `json:"running"`
	Probes         int    `json:"probes"`
	EventsTotal    uint64 `json:"events_total"`
	EventsDropped  uint64 `json:"events_dropped"`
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

// Loss is every event the agent knows it lost: dropped in the kernel ring,
// dropped from its own queue, or lost in delivery. Shed events are counted
// apart because the kernel holds them back on purpose.
func (s TraceStatus) Loss() uint64 {
	return s.KernelDropped + s.QueueDropped + s.DeliveryLost()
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

func (c *Client) getJSON(ctx context.Context, path string, v any) error {
	out, err := c.do(ctx, http.MethodGet, c.API+path, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(out, v)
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

// Series reads the metrics listener: series text up to the value (name and
// labels) to value. Comment lines are skipped.
func (c *Client) Series(ctx context.Context) (map[string]float64, error) {
	if c.Metrics == "" {
		return nil, nil
	}
	out, err := c.do(ctx, http.MethodGet, c.Metrics+"/metrics", nil)
	if err != nil {
		return nil, err
	}
	series := map[string]float64{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		if i < 0 {
			continue
		}
		if v, err := strconv.ParseFloat(line[i+1:], 64); err == nil {
			series[line[:i]] = v
		}
	}
	return series, sc.Err()
}
