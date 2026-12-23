//go:build linux

package ebpf

import (
	"errors"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
)

func TestHugeTTLIsRefused(t *testing.T) {
	h := &FastHTTPHandler{Manager: &Manager{running: true}}
	huge := strconv.FormatInt(math.MaxInt64/int64(time.Millisecond)+1, 10)
	for _, tc := range []struct{ path, body string }{
		{"/api/ebpf/blocklist", `{"entries":[{"ip":"203.0.113.7","ttl_ms":` + huge + `}]}`},
		{"/api/ebpf/blocklist", `{"origin":"jail","entries":[{"ip":"203.0.113.7","ttl_ms":` + huge + `}]}`},
		{"/api/ebpf/allowlist", `{"entries":[{"ip":"203.0.113.7","ttl_ms":` + huge + `}]}`},
		{"/api/ebpf/egress-blocklist", `{"ip":"203.0.113.7","ttl_ms":` + huge + `}`},
		{"/api/ebpf/port-policies", `{"port":8080,"ttl_ms":` + huge + `}`},
	} {
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetMethod("POST")
		ctx.Request.SetRequestURI(tc.path)
		ctx.Request.SetBodyString(tc.body)
		if !h.Handle(&ctx) {
			t.Fatalf("%s: not handled", tc.path)
		}
		if got := ctx.Response.StatusCode(); got != fasthttp.StatusBadRequest {
			t.Errorf("%s %s: status %d, want 400: %s", tc.path, tc.body, got, ctx.Response.Body())
		}
	}
}

func TestTTLNeverWrapsToNoExpiry(t *testing.T) {
	now := time.Now()
	exp := ttlExpiry(math.MaxInt64, now)
	if exp == nil || !exp.After(now) {
		t.Errorf("ttlExpiry(max) = %v, want a deadline after now", exp)
	}
	m := &Manager{}
	for name, err := range map[string]error{
		"blocklist": m.AddToBlocklist("203.0.113.7", -time.Second),
		"allowlist": m.AddToAllowlistPorts("203.0.113.7", -time.Second, nil),
		"egress":    m.AddToEgressBlocklist("203.0.113.7", -time.Second),
	} {
		if !errors.Is(err, errNegativeTTL) {
			t.Errorf("%s with a negative ttl: %v, want errNegativeTTL", name, err)
		}
	}
}
