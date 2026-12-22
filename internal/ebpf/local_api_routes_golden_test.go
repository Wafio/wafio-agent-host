//go:build linux

package ebpf

import (
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

const apiBearer = "Bearer " + apiToken

type apiRouteExpected struct {
	Authorized   apiResponse `json:"authorized"`
	Unauthorized apiResponse `json:"unauthorized"`
	WrongMethod  apiResponse `json:"patch_method"`
}

// TestGoldenAPIRoutes asks every route once on a running host, without a
// token, and with a method no route takes.
func TestGoldenAPIRoutes(t *testing.T) {
	const entry = `{"entries":[{"ip":"192.0.2.9"}]}`
	routes := []apiRequest{
		{Method: "GET", Path: "/api/ebpf/status"},
		{Method: "GET", Path: "/api/ebpf/metrics"},
		{Method: "GET", Path: "/api/ebpf/config"},
		{Method: "PUT", Path: "/api/ebpf/config", Body: `{}`},
		{Method: "GET", Path: "/api/ebpf/blocklist"},
		{Method: "POST", Path: "/api/ebpf/blocklist", Body: entry},
		{Method: "DELETE", Path: "/api/ebpf/blocklist", Body: entry},
		{Method: "GET", Path: "/api/ebpf/allowlist"},
		{Method: "POST", Path: "/api/ebpf/allowlist", Body: entry},
		{Method: "DELETE", Path: "/api/ebpf/allowlist", Body: entry},
		{Method: "GET", Path: "/api/ebpf/geo/blocked"},
		{Method: "PUT", Path: "/api/ebpf/geo/blocked", Body: `{"countries":[{"code":"ID","blocked":true}]}`},
		{Method: "GET", Path: "/api/ebpf/connections"},
		{Method: "GET", Path: "/api/ebpf/bandwidth"},
		{Method: "GET", Path: "/api/ebpf/events"},
		{Method: "GET", Path: "/api/ebpf/port-policies"},
		{Method: "POST", Path: "/api/ebpf/port-policies", Body: `{"port":8080}`},
		{Method: "DELETE", Path: "/api/ebpf/port-policies?port=8080"},
		{Method: "GET", Path: "/api/ebpf/port-policies/config"},
		{Method: "PUT", Path: "/api/ebpf/port-policies/config", Body: `{"enabled":false}`},
		{Method: "GET", Path: "/api/ebpf/egress-blocklist"},
		{Method: "POST", Path: "/api/ebpf/egress-blocklist", Body: `{"ip":"192.0.2.9"}`},
		{Method: "DELETE", Path: "/api/ebpf/egress-blocklist", Body: `{"ip":"192.0.2.9"}`},
		{Method: "GET", Path: "/api/ebpf/trace/status"},
		{Method: "GET", Path: "/api/ebpf/trace/config"},
		{Method: "GET", Path: "/api/ebpf/trace/events"},
		{Method: "GET", Path: "/api/ebpf/trace/events/process"},
		{Method: "GET", Path: "/api/ebpf/trace/events/file"},
		{Method: "GET", Path: "/api/ebpf/trace/events/network"},
		{Method: "GET", Path: "/api/ebpf/trace/events/security"},
		{Method: "GET", Path: "/api/ebpf/trace/stats"},
		{Method: "GET", Path: "/api/ebpf/trace/types"},
		{Method: "GET", Path: "/api/ebpf/trace/policies"},
		{Method: "GET", Path: "/api/ebpf/trace/policies/1"},
		{Method: "GET", Path: "/api/ebpf/trace/enforcement-log"},
		{Method: "DELETE", Path: "/api/ebpf/trace/enforcement-log"},
	}
	var cases []golden.Case
	for _, route := range routes {
		client := apiServer(t, apiManager("running"), apiTracer(t))
		var got apiRouteExpected
		got.Unauthorized = apiDo(t, client, route)
		wrong := route
		wrong.Method, wrong.Authorization = "PATCH", apiBearer
		got.WrongMethod = apiDo(t, client, wrong)
		route.Authorization = apiBearer
		got.Authorized = apiDo(t, client, route)
		cases = append(cases, golden.Case{Name: route.Method + " " + route.Path,
			Input:    map[string]any{"state": "running", "state_means": apiStates["running"], "request": route},
			Expected: got})
	}
	golden.Check(t, "local-api", "routes", cases)
}

type apiSequence struct {
	State string `json:"state"`
	// Requests run in order against one host.
	Requests []apiRequest `json:"requests"`
}

func apiGet(path string) apiRequest {
	return apiRequest{Method: "GET", Path: path, Authorization: apiBearer}
}

func apiSend(method, path, body string) apiRequest {
	return apiRequest{Method: method, Path: path, Authorization: apiBearer, Body: body}
}

func runAPICases(t *testing.T, file string, cases []struct {
	name string
	in   apiSequence
}) {
	t.Helper()
	var out []golden.Case
	for _, c := range cases {
		client := apiServer(t, apiManager(c.in.State), apiTracer(t))
		var responses []apiResponse
		for _, r := range c.in.Requests {
			responses = append(responses, apiDo(t, client, r))
		}
		out = append(out, golden.Case{Name: c.name,
			Input:    map[string]any{"state": c.in.State, "state_means": apiStates[c.in.State], "requests": c.in.Requests},
			Expected: responses})
	}
	golden.Check(t, "local-api", file, out)
}

func TestGoldenAPIAuth(t *testing.T) {
	with := func(auth string) apiRequest {
		return apiRequest{Method: "GET", Path: "/api/ebpf/metrics", Authorization: auth}
	}
	runAPICases(t, "auth", []struct {
		name string
		in   apiSequence
	}{
		{"scheme in any case and padded token", apiSequence{"running", []apiRequest{with("bearer " + apiToken), with("BEARER  " + apiToken + " ")}}},
		{"refused headers", apiSequence{"running", []apiRequest{with("Bearer wrong"), with("Bearer " + apiToken + "x"), with("Bearer"), with("Basic " + apiToken), with(apiToken)}}},
		{"an unknown ebpf path still needs the token", apiSequence{"running", []apiRequest{{Method: "GET", Path: "/api/ebpf/nothing"}}}},
	})
}

func TestGoldenAPIStates(t *testing.T) {
	runAPICases(t, "states", []struct {
		name string
		in   apiSequence
	}{
		{"no manager", apiSequence{"absent", []apiRequest{apiGet("/api/ebpf/status"), apiGet("/api/ebpf/metrics"), apiGet("/api/ebpf/events")}}},
		{"dataplane stopped", apiSequence{"stopped", []apiRequest{apiGet("/api/ebpf/status"), apiGet("/api/ebpf/blocklist"),
			apiSend("PUT", "/api/ebpf/config", `{}`), apiSend("POST", "/api/ebpf/blocklist", `{"entries":[{"ip":"192.0.2.9"}]}`)}}},
		{"a local address is refused before the running check", apiSequence{"stopped", []apiRequest{
			apiSend("POST", "/api/ebpf/blocklist", `{"entries":[{"ip":"127.0.0.1"}]}`),
			apiSend("POST", "/api/ebpf/blocklist", `{"entries":[{"ip":"::/128"}]}`)}}},
		{"bodies that do not decode", apiSequence{"running", []apiRequest{
			apiSend("PUT", "/api/ebpf/config", `{`), apiSend("POST", "/api/ebpf/blocklist", `[]`),
			apiSend("POST", "/api/ebpf/port-policies", `port=80`), apiSend("POST", "/api/ebpf/port-policies", `[{"port":"80"}]`)}}},
		{"jail entries need a lifetime", apiSequence{"running", []apiRequest{
			apiSend("POST", "/api/ebpf/blocklist", `{"origin":"jail","entries":[{"ip":"192.0.2.9"}]}`)}}},
		{"allowlist port scopes", apiSequence{"running", []apiRequest{
			apiSend("POST", "/api/ebpf/allowlist", `{"entries":[{"ip":"192.0.2.9","ports":[{"proto":"tcp","from":22}]}]}`),
			apiSend("POST", "/api/ebpf/allowlist", `{"entries":[{"ip":"192.0.2.9","ports":[{"proto":"tcp","from":0}]}]}`)}}},
		{"port policy without a port", apiSequence{"running", []apiRequest{
			apiSend("POST", "/api/ebpf/port-policies", ``), apiSend("DELETE", "/api/ebpf/port-policies", ``),
			apiSend("DELETE", "/api/ebpf/port-policies?port=70000", ``)}}},
		{"egress entry without an address", apiSequence{"running", []apiRequest{apiSend("POST", "/api/ebpf/egress-blocklist", `{}`)}}},
		{"geo writes in allow mode", apiSequence{"allow", []apiRequest{
			apiSend("PUT", "/api/ebpf/geo/blocked", `{"countries":[{"code":"ID","blocked":true}]}`)}}},
		{"event limits", apiSequence{"running", []apiRequest{apiGet("/api/ebpf/events?limit=1"), apiGet("/api/ebpf/events?limit=x")}}},
		{"trace event filters", apiSequence{"absent", []apiRequest{apiGet("/api/ebpf/trace/events?limit=1"),
			apiGet("/api/ebpf/trace/events?min_severity=MEDIUM"), apiGet("/api/ebpf/trace/events?min_severity=unknown&limit=-1"),
			apiGet("/api/ebpf/trace/events/file?min_severity=high")}}},
		{"policy ids", apiSequence{"absent", []apiRequest{apiGet("/api/ebpf/trace/policies/2"), apiGet("/api/ebpf/trace/policies/x"),
			apiGet("/api/ebpf/trace/policies/0"), apiGet("/api/ebpf/trace/policies/4294967297")}}},
		{"a cleared enforcement log stays empty", apiSequence{"absent", []apiRequest{
			apiSend("DELETE", "/api/ebpf/trace/enforcement-log", ``), apiGet("/api/ebpf/trace/enforcement-log")}}},
		{"unknown paths", apiSequence{"running", []apiRequest{apiGet("/api/ebpf/nothing"), apiGet("/api/ebpf/trace/nothing"),
			apiGet("/api/ebpf/status/"), apiGet("/other")}}},
	})
}
