package agent

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// Every refusal below happens before a map changes, on a host with no
// managers registered. The order of the checks is part of what the control
// plane sees in the acknowledgement.
func TestApplyEBPFBundleRefusals(t *testing.T) {
	alert := func(id string) string {
		return `{"id":` + id + `,"name":"p","enabled":true,"action":"alert","match_comm":"nc"}`
	}
	tests := []struct {
		name    string
		payload string
		want    string
	}{
		{"not json", `not json`, "invalid character"},
		{"empty object", `{}`, "empty host bundle"},
		{"unknown section", `{"bogus":{}}`, `unsupported host bundle section "bogus"`},
		{"unknown section beats null policies", `{"trace_policies":null,"bogus":1}`, `unsupported host bundle section "bogus"`},
		{"null policies", `{"trace_policies":null}`, "trace_policies must be an array"},
		{"policies not an array", `{"trace_policies":{}}`, "cannot unmarshal"},
		{"policy without a name", `{"trace_policies":[{"id":1}]}`, "policy name is required"},
		{"policy without an id", `{"trace_policies":[{"name":"p"}]}`, "invalid or duplicate policy identity"},
		{"duplicate policy id", `{"trace_policies":[` + alert("5") + `,` + alert("5") + `]}`, "invalid or duplicate policy identity"},
		{"policies without a trace manager", `{"trace_policies":[` + alert("5") + `]}`, "runtime tracing unavailable"},
		{"policies are checked before the state", `{"trace_policies":[` + alert("5") + `],"ebpf_state":null}`, "runtime tracing unavailable"},
		{"trace settings with nothing to take them", `{"ebpf_state":{"trace_config":{"enabled":true}}}`, "runtime tracing unavailable"},
		{"null state", `{"ebpf_state":null}`, "ebpf_state must be an object"},
		{"state not an object", `{"ebpf_state":[]}`, "STATE_INVALID"},
		{"state that fails validation", `{"ebpf_state":{"blocklist":[{"ip":"10.0.0.0/33"}]}}`, "the previous firewall policy stays in force"},
		{"firewall state without a firewall", `{"ebpf_state":{"blocklist":[{"ip":"10.1.1.1"}]}}`, "firewall unavailable"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := applyEBPFBundleWith([]byte(tc.payload), 0, false)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestApplyEBPFBundleAcceptsAnEmptyState(t *testing.T) {
	if err := applyEBPFBundleWith([]byte(`{"ebpf_state":{}}`), 0, false); err != nil {
		t.Fatalf("an empty desired state with no managers: %v", err)
	}
}

// A tracer that did not start must not keep the firewall policy from the host.
func TestTraceSettingsWithoutTracingDoNotRefuseTheFirewall(t *testing.T) {
	previous := ebpfGRPCEBPFMgr
	t.Cleanup(func() { ebpfGRPCEBPFMgr = previous })
	ebpfGRPCEBPFMgr = &wafebpf.Manager{}
	if err := applyTraceConfig(&wafebpf.TraceConfigAPI{Enabled: true}); err != nil {
		t.Fatalf("trace settings on a host without tracing: %v", err)
	}
}

// A refused firewall part does not take the trace policies with it.
func TestRefusedFirewallPartLeavesTheTracePolicies(t *testing.T) {
	previous := ebpfGRPCTraceMgr
	t.Cleanup(func() { ebpfGRPCTraceMgr = previous })
	ebpfGRPCTraceMgr = wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil)
	err := applyEBPFBundleWith([]byte(`{"trace_policies":[{"id":5,"name":"p","action":"alert"}],"ebpf_state":{"port_policies":[{"port":22,"action":"nope"}]}}`), 1, false)
	if err == nil || !strings.HasPrefix(err.Error(), applyRefusedPrefix) {
		t.Fatalf("error %v, want the firewall refusal", err)
	}
	if got := ebpfGRPCTraceMgr.ListPolicies(); len(got) != 1 || got[0].ID != 5 {
		t.Fatalf("trace policies %v", got)
	}
}

// A policy pushed to a running host is judged against the one in force; the
// restore of the saved policy is not.
func TestRefusedPolicyIsJudgedAgainstTheOneInForce(t *testing.T) {
	denyAll := &wafebpf.PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"}
	cfg := &wafebpf.FullConfigAPI{Global: wafebpf.GlobalConfigAPI{EnableConntrack: true}}
	asked := 0
	env := firewallEnv{sshPorts: []uint16{22}, exemptions: true,
		acceptRefused: func(wafebpf.FirewallSafetyInput, bool, error) ([]wafebpf.FirewallWarning, error) {
			asked++
			return []wafebpf.FirewallWarning{{Code: "SSH_ALLOW_REQUIRED"}}, nil
		}}
	s := &ebpfDesiredState{Config: cfg, PortPolicyConfig: denyAll}
	if warnings, err := validateEBPFStateWith(s, env); err != nil || len(warnings) != 1 || asked != 1 {
		t.Fatalf("warnings %v, error %v, asked %d times", warnings, err, asked)
	}
	namedWas := namedSSHPorts
	t.Cleanup(func() { namedSSHPorts = namedWas })
	namedSSHPorts = func() []uint16 { return nil }
	s.saved = true
	if _, err := validateEBPFStateWith(s, env); err == nil || asked != 1 {
		t.Fatalf("error %v, asked %d times, want the restore judged alone", err, asked)
	}
}

// An applied state tries the XDP address families that could not be armed again.
func TestAppliedStateRearmsXDP(t *testing.T) {
	previous, rearmWas := ebpfGRPCEBPFMgr, rearmXDP
	t.Cleanup(func() { ebpfGRPCEBPFMgr, rearmXDP = previous, rearmWas })
	ebpfGRPCEBPFMgr = wafebpf.NewManager(wafebpf.ManagerConfig{}, nil)
	armed := 0
	rearmXDP = func(*wafebpf.Manager) { armed++ }
	if err := applyEBPFBundleWith([]byte(`{"ebpf_state":{}}`), 0, false); err != nil {
		t.Fatal(err)
	}
	if armed != 1 {
		t.Fatalf("armed %d times, want once", armed)
	}
}

// The choice for Kill blocking goes to the tracer before the policies of the same push,
// so it applies although they are refused. Policies without it mean that nobody chose; a
// bundle without policies says nothing about it.
func TestApplyEBPFBundleKillBlocking(t *testing.T) {
	mgrWas, setWas := ebpfGRPCTraceMgr, setKillBlocking
	t.Cleanup(func() { ebpfGRPCTraceMgr, setKillBlocking = mgrWas, setWas })
	ebpfGRPCTraceMgr = wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil)
	var got []string // the choice, and the policies in force when it arrived
	setKillBlocking = func(tm *wafebpf.TraceManager, choice *bool) {
		s := "nobody"
		if choice != nil {
			s = fmt.Sprint(*choice)
		}
		got = append(got, fmt.Sprintf("%s/%d", s, len(tm.ListPolicies())))
	}
	const policies = `{"trace_policies":[{"id":5,"name":"p","action":"alert"}]`
	for _, tc := range []struct{ payload, call, err string }{
		{policies + `,"kill_blocking":true}`, "true/0", ""},
		{`{"trace_policies":[{"id":6}],"kill_blocking":false}`, "false/1", "policy name is required"},
		{policies + `}`, "nobody/1", ""},
		{`{"ebpf_state":{}}`, "", ""},
		{`{"trace_policies":[],"kill_blocking":"yes"}`, "", "kill_blocking must be true or false"},
		{`{"trace_policies":[],"kill_blocking":null}`, "", "kill_blocking must be true or false"},
	} {
		got = nil
		err := applyEBPFBundleWith([]byte(tc.payload), 0, false)
		if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: error %v, want %q", tc.payload, err, tc.err)
		}
		if want := strings.Fields(tc.call); !slices.Equal(got, want) {
			t.Errorf("%s: choice calls %q, want %q", tc.payload, got, want)
		}
	}
	if n := len(ebpfGRPCTraceMgr.ListPolicies()); n != 1 {
		t.Errorf("%d policies in force after the refused bundles, want 1", n)
	}
}
