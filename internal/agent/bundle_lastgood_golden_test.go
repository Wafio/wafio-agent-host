//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

var savedAt = regexp.MustCompile(`"saved_at":"[^"]*"`)

// stateDirs points the two state locations at a temporary directory. In
// golden inputs a location is named "first" or "second".
func stateDirs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := defaultFirewallStateFiles
	t.Cleanup(func() { defaultFirewallStateFiles = old })
	defaultFirewallStateFiles = []string{filepath.Join(dir, "first", "last-good.json"), filepath.Join(dir, "second", "last-good.json")}
	t.Setenv(envFirewallStateFile, "")
	return dir
}

func writeState(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

type writtenFile struct {
	Location string      `json:"location"`
	Content  string      `json:"content"`
	FileMode fs.FileMode `json:"file_mode"`
	DirMode  fs.FileMode `json:"dir_mode"`
}

func writtenFiles(t *testing.T) []writtenFile {
	t.Helper()
	var out []writtenFile
	for i, path := range defaultFirewallStateFiles {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		dir, err := os.Stat(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(filepath.Dir(path))
		if err != nil || len(entries) != 1 {
			t.Fatalf("temporary file left behind: %v %v", entries, err)
		}
		out = append(out, writtenFile{[]string{"first", "second"}[i],
			savedAt.ReplaceAllString(string(raw), `"saved_at":"<saved_at>"`), info.Mode().Perm(), dir.Mode().Perm()})
	}
	return out
}

type saveInput struct {
	Generation     int64            `json:"generation"`
	State          string           `json:"ebpf_state"`
	Pinned         []netip.AddrPort `json:"pinned_endpoints"`
	FirstBlocked   bool             `json:"first_location_unwritable,omitempty"`
	NewEndpoints   []netip.AddrPort `json:"later_endpoints,omitempty"`
	EndpointUpdate bool             `json:"update_endpoints,omitempty"`
}

func TestGoldenLastGoodWrite(t *testing.T) {
	pinned := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:9090"), netip.MustParseAddrPort("[2001:db8::1]:9090")}
	moved := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.11:9090")}
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   saveInput
	}{
		{"compact record with endpoints", saveInput{Generation: 3, State: "{ \"blocklist\" : [ ],\n \"note\":\"<a&b>\u2028\" }", Pinned: pinned}},
		{"without endpoints", saveInput{Generation: 9007199254740993, State: `{}`}},
		{"second location when the first cannot be written", saveInput{Generation: 3, State: `{}`, FirstBlocked: true}},
		{"new endpoints rewrite the record", saveInput{Generation: 3, State: `{}`, Pinned: pinned, NewEndpoints: moved, EndpointUpdate: true}},
		{"the same endpoints leave the record", saveInput{Generation: 3, State: `{}`, Pinned: pinned, NewEndpoints: pinned, EndpointUpdate: true}},
	} {
		bundleHost(t, false)
		dir := stateDirs(t)
		if c.in.FirstBlocked {
			writeState(t, filepath.Join(dir, "first"), "not a directory")
		}
		if c.in.Pinned != nil {
			pinnedCPEndpoints.Store(&c.in.Pinned)
		}
		saveLastGoodFirewall(json.RawMessage(c.in.State), c.in.Generation)
		if c.in.EndpointUpdate {
			updateSavedControlPlane(c.in.NewEndpoints)
		}
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: writtenFiles(t)})
	}
	golden.Check(t, "bundle", "last_good_write", cases)
}

type loadInput struct {
	// First and Second are file contents; absent means no file.
	First      *string `json:"first,omitempty"`
	Second     *string `json:"second,omitempty"`
	FirstNoDir bool    `json:"first_parent_is_a_file,omitempty"`
}

type loadResult struct {
	Location     string   `json:"location"`
	Generation   int64    `json:"generation"`
	SavedAt      string   `json:"saved_at"`
	ControlPlane []string `json:"endpoints"`
	State        string   `json:"ebpf_state"`
	Error        string   `json:"error"`
}

func loadState(t *testing.T, in loadInput) loadResult {
	t.Helper()
	dir := stateDirs(t)
	for i, content := range []*string{in.First, in.Second} {
		if content != nil {
			writeState(t, defaultFirewallStateFiles[i], *content)
		}
	}
	if in.FirstNoDir {
		writeState(t, filepath.Join(dir, "first"), "not a directory")
	}
	rec, path, err := loadLastGoodFirewall()
	var r loadResult
	if err != nil {
		r.Error = strings.ReplaceAll(err.Error(), dir, "$DIR")
	}
	if rec != nil {
		r = loadResult{Location: filepath.Base(filepath.Dir(path)), Generation: rec.Generation,
			SavedAt:      rec.SavedAt.Format("2006-01-02T15:04:05.999999999Z07:00"),
			ControlPlane: endpointStrings(rec.endpoints()), State: string(rec.State)}
	}
	return r
}

func record(generation int, savedAt, extra string) *string {
	s := fmt.Sprintf(`{"version":1,"generation":%d,"saved_at":%q%s,"ebpf_state":{}}`, generation, savedAt, extra)
	return &s
}

func TestGoldenLastGoodLoad(t *testing.T) {
	const early, late = "2025-01-02T03:04:05Z", "2025-01-02T03:04:06Z"
	text := func(s string) *string { return &s }
	endpoints := []string{`"192.0.2.1:9090"`, `"not-an-endpoint"`, `"192.0.2.2:0"`, `"cp.example:9090"`}
	for i := range 20 {
		endpoints = append(endpoints, fmt.Sprintf(`"198.51.100.%d:9090"`, i+1))
	}
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   loadInput
	}{
		{"no file", loadInput{}},
		{"only the second file", loadInput{Second: record(2, early, "")}},
		{"the higher generation wins", loadInput{First: record(2, late, ""), Second: record(3, early, "")}},
		{"then the later save", loadInput{First: record(3, early, ""), Second: record(3, late, "")}},
		{"a tie keeps the first", loadInput{First: record(3, early, ""), Second: record(3, early, "")}},
		{"a corrupt file is skipped", loadInput{First: text(`{"version":1,`), Second: record(1, early, "")}},
		{"both unusable", loadInput{First: text(""), Second: text(`{}`)}},
		{"unknown version", loadInput{First: text(`{"version":2,"generation":9,"ebpf_state":{}}`)}},
		{"no state", loadInput{First: text(`{"version":1,"generation":9}`)}},
		{"a wrong type", loadInput{First: text(`{"version":1,"generation":"9","ebpf_state":{}}`)}},
		{"unknown keys are ignored", loadInput{First: record(4, early, `,"later_field":true`)}},
		{"a parent that is a file counts as no file", loadInput{FirstNoDir: true}},
		{"unusable endpoints are skipped and the rest capped", loadInput{First: record(1, early, `,"control_plane":[`+strings.Join(endpoints, ",")+`]`)}},
	} {
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: loadState(t, c.in)})
	}
	golden.Check(t, "bundle", "last_good_load", cases)
}

func TestGoldenDNSRelaxation(t *testing.T) {
	deny := `"port_policy_config":{"enabled":true,"default_ingress":"allow","default_egress":"deny"}`
	var cases []golden.Case
	for _, c := range []struct{ name, state string }{
		{"egress deny gains DNS rules", `{` + deny + `}`},
		{"the rules go after the saved ones and other keys stay", `{` + deny + `,"port_policies":[{"port":53,"proto":"udp","direction":"egress","action":"drop"}],"future_key":{"a":1}}`},
		{"port policy switched off", `{"port_policy_config":{"enabled":false,"default_egress":"deny"}}`},
		{"egress allowed", `{"port_policy_config":{"enabled":true,"default_ingress":"deny","default_egress":"allow"}}`},
		{"no port policy config", `{"blocklist":[]}`},
		{"a state that does not decode", `{` + deny + `,"port_policies":{}}`},
	} {
		out, relaxed := relaxEgressForDNS(json.RawMessage(c.state))
		cases = append(cases, golden.Case{Name: c.name, Input: map[string]any{"ebpf_state": c.state},
			Expected: map[string]any{"relaxed": relaxed, "ebpf_state": out}})
	}
	golden.Check(t, "bundle", "dns_relaxation", cases)
}

type restoreInput struct {
	Record *string `json:"record"`
	// Relaxed is the policy source left by a start with DNS allowed; set
	// only for the re-apply after the control plane is pinned.
	Relaxed *policySourceInfo `json:"relaxed_source,omitempty"`
	Reapply bool              `json:"reapply,omitempty"`
}

type restoreResult struct {
	PolicySource    json.RawMessage `json:"policy_source"`
	StillRelaxed    bool            `json:"still_relaxed"`
	RecordUnchanged bool            `json:"record_unchanged"`
}

func runRestore(t *testing.T, in restoreInput) restoreResult {
	t.Helper()
	_, stateFile := bundleHost(t, false)
	if in.Record != nil {
		writeState(t, stateFile, *in.Record)
	}
	if in.Reapply {
		currentPolicySource.Store(in.Relaxed)
		restoredRelaxed.Store(true)
		reapplyUnrelaxed()
	} else {
		restoreLastGoodFirewall(context.Background(), "")
	}
	after, _ := os.ReadFile(stateFile)
	return restoreResult{json.RawMessage(policySourceJSON()), restoredRelaxed.Load(), in.Record == nil || string(after) == *in.Record}
}

func TestGoldenRestore(t *testing.T) {
	const early = "2025-01-02T03:04:05Z"
	withState := func(state string) *string {
		s := `{"version":1,"generation":5,"saved_at":"` + early + `","ebpf_state":` + state + `}`
		return &s
	}
	corrupt := "{"
	relaxed := &policySourceInfo{Source: "saved", Generation: 5, SavedAt: goldenTime, DNSRelaxed: true}
	live := &policySourceInfo{Source: "live", Generation: 6}
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   restoreInput
	}{
		{"no record", restoreInput{}},
		{"an unreadable record", restoreInput{Record: &corrupt}},
		{"the saved state is applied", restoreInput{Record: withState(`{}`)}},
		{"a saved state the checks refuse", restoreInput{Record: withState(`{"geo_mode":"deny"}`)}},
		{"a saved state the host cannot apply", restoreInput{Record: withState(`{"blocklist":[]}`)}},
		{"a null state", restoreInput{Record: withState(`null`)}},
		{"re-apply drops the DNS flag", restoreInput{Record: withState(`{}`), Relaxed: relaxed, Reapply: true}},
		{"a failed re-apply stays relaxed", restoreInput{Record: withState(`{"blocklist":[]}`), Relaxed: relaxed, Reapply: true}},
		{"a later push keeps its source", restoreInput{Record: withState(`{}`), Relaxed: live, Reapply: true}},
		{"re-apply without a record", restoreInput{Relaxed: relaxed, Reapply: true}},
	} {
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: runRestore(t, c.in)})
	}
	golden.Check(t, "bundle", "restore", cases)
}
