//go:build linux

package agent

import (
	"cmp"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-agent-host/internal/golden"
)

// decoderText is the part of an error that only the Go JSON decoder words so.
var decoderText = regexp.MustCompile(`(json: |invalid character |unexpected end of JSON).*?(; the previous|$)`)

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return decoderText.ReplaceAllString(err.Error(), "<decode error>$2")
}

// bundleHost gives the test a host with no dataplane, its own globals and a
// state file in a temporary directory. tracing installs a trace manager.
func bundleHost(t *testing.T, tracing bool) (*wafebpf.TraceManager, string) {
	t.Helper()
	stateFile := filepath.Join(t.TempDir(), "last-good.json")
	t.Setenv(envFirewallStateFile, stateFile)
	ebpfGRPCMu.Lock()
	cfg, eMgr, tMgr := ebpfGRPCCfg, ebpfGRPCEBPFMgr, ebpfGRPCTraceMgr
	ebpfGRPCCfg, ebpfGRPCEBPFMgr, ebpfGRPCTraceMgr = nil, nil, nil
	var tm *wafebpf.TraceManager
	if tracing {
		tm = quietTraceManager()
		ebpfGRPCTraceMgr = tm
	}
	ebpfGRPCMu.Unlock()
	source, relaxed, pinned := currentPolicySource.Load(), restoredRelaxed.Load(), pinnedCPEndpoints.Load()
	currentPolicySource.Store(nil)
	restoredRelaxed.Store(false)
	pinnedCPEndpoints.Store(nil)
	t.Cleanup(func() {
		ebpfGRPCMu.Lock()
		ebpfGRPCCfg, ebpfGRPCEBPFMgr, ebpfGRPCTraceMgr = cfg, eMgr, tMgr
		ebpfGRPCMu.Unlock()
		currentPolicySource.Store(source)
		restoredRelaxed.Store(relaxed)
		pinnedCPEndpoints.Store(pinned)
	})
	return tm, stateFile
}

func sortedPolicies(tm *wafebpf.TraceManager) []wafebpf.EnforcementPolicy {
	if tm == nil {
		return nil
	}
	policies := tm.ListPolicies()
	slices.SortFunc(policies, func(a, b wafebpf.EnforcementPolicy) int { return cmp.Compare(a.ID, b.ID) })
	return policies
}

type bundleInput struct {
	Bundle     string `json:"bundle_json"`
	Generation int64  `json:"generation"`
	Tracing    bool   `json:"tracing"`
}

type bundleResult struct {
	Error        string                      `json:"error"`
	Policies     []wafebpf.EnforcementPolicy `json:"policies"`
	Saved        bool                        `json:"last_good_saved"`
	PolicySource json.RawMessage             `json:"policy_source"`
}

const goldenPolicy = `{"id":1,"name":"before","enabled":true,"event_types":["execve"],"match_comm":"nc","action":"alert"}`

// runBundle applies in to a host that already enforces goldenPolicy.
func runBundle(t *testing.T, in bundleInput) bundleResult {
	t.Helper()
	tm, stateFile := bundleHost(t, in.Tracing)
	if tm != nil {
		var before wafebpf.EnforcementPolicy
		if err := json.Unmarshal([]byte(goldenPolicy), &before); err != nil {
			t.Fatal(err)
		}
		if err := tm.ReplacePolicies([]wafebpf.EnforcementPolicy{before}); err != nil {
			t.Fatal(err)
		}
	}
	err := applyEBPFBundleWith([]byte(in.Bundle), in.Generation, true)
	_, statErr := os.Stat(stateFile)
	return bundleResult{Error: errorText(err), Policies: sortedPolicies(tm), Saved: statErr == nil,
		PolicySource: json.RawMessage(policySourceJSON())}
}

func TestGoldenHostBundle(t *testing.T) {
	policy := func(fields string) string { return `{"trace_policies":[{` + fields + `}]}` }
	var cases []golden.Case
	for _, c := range []struct{ name, bundle string }{
		{"not an object", `[1]`},
		{"empty bundle", `{}`},
		{"unknown section", `{"ebpf_state":{},"waf_rules":[]}`},
		{"trace_policies null", `{"trace_policies":null}`},
		{"trace_policies not an array", `{"trace_policies":{}}`},
		{"policies replace the previous ones", `{"trace_policies":[{"id":3,"name":"c","enabled":true,"event_types":["openat"],"match_filename":"/etc/shadow","action":"monitor"},{"id":2,"name":"b","enabled":false,"action":"simulate","match_comm":"sh"}]}`},
		{"an empty list removes every policy", `{"trace_policies":[]}`},
		{"duplicate policy id", `{"trace_policies":[{"id":2,"name":"a","action":"alert","match_comm":"sh"},{"id":2,"name":"b","action":"alert","match_comm":"sh"}]}`},
		{"policy without id", policy(`"name":"a","action":"alert","match_comm":"sh"`)},
		{"policy without name", policy(`"id":2,"action":"alert","match_comm":"sh"`)},
		{"unknown action", policy(`"id":2,"name":"a","action":"explode","match_comm":"sh"`)},
		{"broad kill without acknowledgement becomes alert", policy(`"id":2,"name":"a","enabled":true,"action":"kill","event_types":["execve"]`)},
		{"acknowledged broad kill stays", policy(`"id":2,"name":"a","enabled":true,"action":"kill","event_types":["execve"],"kill_acknowledged":true`)},
		{"ebpf_state null", `{"ebpf_state":null}`},
		{"ebpf_state not an object", `{"ebpf_state":[]}`},
		{"empty state applies and is saved", `{"ebpf_state":{}}`},
		{"unknown state keys are ignored", `{"ebpf_state":{"future_key":1}}`},
		{"invalid address is refused", `{"ebpf_state":{"blocklist":[{"ip":"300.1.1.1"}]}}`},
		{"a refused state does not hold back the policies", `{"trace_policies":[],"ebpf_state":{"geo_mode":"deny"}}`},
		{"a failed apply restores the previous policies", `{"trace_policies":[],"ebpf_state":{"blocklist":[]}}`},
		{"trace config without a loaded tracer", `{"ebpf_state":{"trace_config":{"enabled":true,"event_types":["execve"],"min_severity":"info"}}}`},
	} {
		in := bundleInput{Bundle: c.bundle, Generation: 7, Tracing: true}
		cases = append(cases, golden.Case{Name: c.name, Input: in, Expected: runBundle(t, in)})
	}
	untraced := bundleInput{Bundle: `{"trace_policies":[]}`, Generation: 7}
	cases = append(cases, golden.Case{Name: "policies without a tracer", Input: untraced, Expected: runBundle(t, untraced)})
	golden.Check(t, "bundle", "host_bundle", cases)
}

type delivery struct {
	Generation int64  `json:"generation"`
	Bundle     string `json:"bundle_json"`
	ApplyError string `json:"apply_error,omitempty"`
}

type deliveryResult struct {
	Error   string `json:"error"`
	Applied bool   `json:"applied"`
}

func TestGoldenBundleGenerations(t *testing.T) {
	const state, other, policies = `{"ebpf_state":{}}`, `{"ebpf_state":{"blocklist":[]}}`, `{"trace_policies":[]}`
	const both = `{"ebpf_state":{},"trace_policies":[]}`
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   []delivery
	}{
		{"a generation must be positive", []delivery{{0, state, ""}, {-1, state, ""}}},
		{"the same delivery applies once", []delivery{{4, state, ""}, {4, state, ""}}},
		{"same generation with new content applies", []delivery{{4, state, ""}, {4, other, ""}, {4, other, ""}}},
		{"an older generation is stale", []delivery{{4, state, ""}, {3, state, ""}, {5, state, ""}}},
		{"each section keeps its own generation", []delivery{{4, state, ""}, {2, policies, ""}, {3, both, ""}, {4, both, ""}, {4, both, ""}}},
		{"a failed apply is not recorded", []delivery{{4, state, "firewall unavailable"}, {4, state, ""}, {4, state, ""}}},
		{"an empty object is never a duplicate", []delivery{{4, `{}`, ""}, {4, `{}`, ""}}},
		{"not an object", []delivery{{4, `7`, ""}}},
	} {
		var results []deliveryResult
		applier := &hostBundleApplier{}
		for _, d := range c.in {
			var r deliveryResult
			applier.apply = func([]byte, int64) error {
				r.Applied = true
				if d.ApplyError != "" {
					return errors.New(d.ApplyError)
				}
				return nil
			}
			r.Error = errorText(applier.applyBundle(&agentv1.BundleUpdate{Generation: d.Generation, BundleJson: []byte(d.Bundle)}))
			results = append(results, r)
		}
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: results})
	}
	golden.Check(t, "bundle", "generations", cases)
}
