//go:build linux

package agent

import (
	"strings"
	"testing"

	"github.com/valyala/fasthttp"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type listenerInput struct {
	// Token is the listener's own token; "" when none was set up.
	Token         string `json:"token"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	Authorization string `json:"authorization,omitempty"`
}

type listenerExpected struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// TestGoldenLocalListener covers what the listener itself answers, with no
// route handler mounted behind it.
func TestGoldenLocalListener(t *testing.T) {
	const token, bearer = "golden-token", "Bearer golden-token"
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   listenerInput
	}{
		{"healthz needs no token", listenerInput{token, "GET", "/healthz", ""}},
		{"healthz ignores a wrong token", listenerInput{token, "GET", "/healthz", "Bearer wrong"}},
		{"healthz takes any method", listenerInput{token, "POST", "/healthz", ""}},
		{"a query leaves healthz open", listenerInput{token, "GET", "/healthz?full=1", ""}},
		{"a longer path is not healthz", listenerInput{token, "GET", "/healthz/", ""}},
		{"an unknown path needs the token", listenerInput{token, "GET", "/metrics", ""}},
		{"an unknown path with the token", listenerInput{token, "GET", "/metrics", bearer}},
		{"an agent without a token serves healthz", listenerInput{"", "GET", "/healthz", ""}},
		{"an agent without a token refuses the rest", listenerInput{"", "GET", "/metrics", "Bearer "}},
	} {
		var req fasthttp.Request
		req.Header.SetMethod(c.in.Method)
		req.SetRequestURI(c.in.Path)
		if c.in.Authorization != "" {
			req.Header.Set("Authorization", c.in.Authorization)
		}
		var ctx fasthttp.RequestCtx
		ctx.Init(&req, nil, nil)
		ctx.Response.Header.SetNoDefaultContentType(true)
		withLocalAPIAuth(c.in.Token, "", ownTokenFile, agentHandler(nil, nil, nil))(&ctx)
		headers := map[string]string{}
		for name, value := range ctx.Response.Header.All() {
			if key := strings.ToLower(string(name)); key != "date" && key != "content-length" && len(value) > 0 {
				headers[key] = string(value)
			}
		}
		cases = append(cases, golden.Case{Name: c.name, Input: c.in,
			Expected: listenerExpected{ctx.Response.StatusCode(), headers, string(ctx.Response.Body())}})
	}
	golden.Check(t, "local-api", "listener", cases)
}
