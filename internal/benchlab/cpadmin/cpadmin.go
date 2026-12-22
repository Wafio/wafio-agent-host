// Package cpadmin is the client of the fake control plane's admin listener:
// what the lab tools use to push policies and read what the control plane
// has received.
package cpadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to the admin listener of fakecp.
type Client struct {
	Base string // e.g. http://127.0.0.1:9091
	http http.Client
}

// New returns a client for the admin listener at base.
func New(base string) *Client {
	return &Client{Base: base, http: http.Client{Timeout: 10 * time.Second}}
}

// The firewall profiles the fake control plane can push. Default is what a new
// host gets: everything on, nothing dropped. Enforce drops, with limits no
// probe reaches. Flood drops what goes over low per-source limits.
const (
	ProfileDefault = "default"
	ProfileEnforce = "enforce"
	ProfileFlood   = "flood"
)

// Sent is the answer to a push: the monotonic time the control plane handed
// the message to the stream, and the command id the agent will acknowledge.
type Sent struct {
	SentNs    int64  `json:"sent_ns"`
	CommandID string `json:"command_id"`
}

func (c *Client) call(ctx context.Context, method, path string, q url.Values, out any) error {
	u := c.Base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(nil))
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: status %d: %.200s", method, path, resp.StatusCode, body)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}

// State pushes the firewall policy of a named profile ("default", "enforce").
func (c *Client) State(ctx context.Context, profile string) (Sent, error) {
	var s Sent
	return s, c.call(ctx, http.MethodPost, "/push/state", url.Values{"profile": {profile}}, &s)
}

// Block pushes the current profile with these addresses on the blocklist.
func (c *Client) Block(ctx context.Context, ips []string) (Sent, error) {
	var s Sent
	return s, c.call(ctx, http.MethodPost, "/push/state", url.Values{"block": {strings.Join(ips, ",")}}, &s)
}

// Policies pushes a named set of trace policies ("kill", "none").
func (c *Client) Policies(ctx context.Context, set string) (Sent, error) {
	var s Sent
	return s, c.call(ctx, http.MethodPost, "/push/policies", url.Values{"set": {set}}, &s)
}

// Counts reads the raw counter document, decoded into v.
func (c *Client) Counts(ctx context.Context, v any) error {
	return c.call(ctx, http.MethodGet, "/counts", nil, v)
}
