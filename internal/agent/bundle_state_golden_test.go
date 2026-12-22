//go:build linux

package agent

import (
	"encoding/json"
	"testing"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-agent-host/internal/golden"
)

type stateEnv struct {
	SSHPorts             []uint16 `json:"ssh_ports,omitempty"`
	ControlPlanePort     uint16   `json:"control_plane_port,omitempty"`
	Exemptions           bool     `json:"exemptions"`
	ControlPlaneUnpinned bool     `json:"control_plane_unpinned,omitempty"`
	GeoAllow             bool     `json:"geo_allow_supported,omitempty"`
	AllowlistPorts       bool     `json:"allowlist_ports_supported,omitempty"`
}

type stateInput struct {
	Env   stateEnv        `json:"env"`
	State json.RawMessage `json:"state"`
}

type stateResult struct {
	Code      string                    `json:"refused_code"`
	Error     string                    `json:"refused"`
	Skipped   int                       `json:"allowlist_scoped_skipped"`
	Allowlist []wafebpf.AllowlistEntry  `json:"allowlist"`
	Config    *wafebpf.FullConfigAPI    `json:"config,omitempty"`
	Warnings  []wafebpf.FirewallWarning `json:"warnings"`
}

// checkState runs the checks of parseBundleState with a given host.
func checkState(t *testing.T, in stateInput) stateResult {
	t.Helper()
	var s ebpfDesiredState
	if err := json.Unmarshal(in.State, &s); err != nil {
		t.Fatal(err)
	}
	normalizeEBPFState(&s)
	env := firewallEnv{sshPorts: in.Env.SSHPorts, controlPlanePort: in.Env.ControlPlanePort, exemptions: in.Env.Exemptions,
		controlPlaneUnpinned: in.Env.ControlPlaneUnpinned, geoAllow: in.Env.GeoAllow, allowlistPorts: in.Env.AllowlistPorts}
	r := stateResult{Skipped: mergeScopedAllowlist(&s, env.allowlistPorts)}
	r.Allowlist, r.Config = s.Allowlist, s.Config
	warnings, err := validateEBPFStateWith(&s, env)
	if err != nil {
		r.Code, _ = wafebpf.FirewallErrorCode(err)
		r.Error = err.Error()
	}
	r.Warnings = warnings
	return r
}

func TestGoldenStateChecks(t *testing.T) {
	const conntrack = `"config":{"global":{"enable_conntrack":true}},`
	const denyIn = conntrack + `"port_policy_config":{"enabled":true,"default_ingress":"deny","default_egress":"allow"}`
	const denyOut = conntrack + `"port_policy_config":{"enabled":true,"default_ingress":"allow","default_egress":"deny"}`
	allow22 := `,"port_policies":[{"port":22,"proto":"tcp","direction":"ingress","action":"allow"}]`
	scoped := `{"allowlist":[{"ip":"192.0.2.1"},{"ip":"192.0.2.2","ports":[{"proto":"tcp","from":22}]}],` +
		`"allowlist_scoped":[{"ip":"192.0.2.3","ports":[{"proto":"tcp","from":8000,"to":8100}]},{"ip":"192.0.2.4"}]}`
	host := stateEnv{SSHPorts: []uint16{22}, Exemptions: true}
	ports := host
	ports.AllowlistPorts = true
	old := host
	old.Exemptions = false
	unpinned := host
	unpinned.ControlPlaneUnpinned, unpinned.ControlPlanePort = true, 8443
	var cases []golden.Case
	for _, c := range []struct {
		name  string
		env   stateEnv
		state string
	}{
		{"empty state", host, `{}`},
		{"ingress deny without an SSH rule", host, `{` + denyIn + `}`},
		{"ingress deny with SSH allowed", host, `{` + denyIn + allow22 + `}`},
		{"ingress deny guards the detected SSH port", stateEnv{SSHPorts: []uint16{2222}, Exemptions: true}, `{` + denyIn + allow22 + `}`},
		{"no detected SSH port assumes 22", stateEnv{Exemptions: true}, `{` + denyIn + allow22 + `}`},
		{"ingress deny needs connection tracking", host, `{"port_policy_config":{"enabled":true,"default_ingress":"deny"}}`},
		{"egress deny warns about missing rules", host, `{` + denyOut + `}`},
		{"egress deny needs DNS while the control plane is unpinned", unpinned, `{` + denyOut + `}`},
		{"egress deny on an object without exemptions", old, `{` + denyOut + `}`},
		{"a rule with port zero", host, `{"port_policies":[{"port":0,"action":"allow"}]}`},
		{"a rule with an unknown action", host, `{"port_policies":[{"port":80,"action":"reject"}]}`},
		{"an unknown geo mode", host, `{"geo_mode":"deny"}`},
		{"an invalid address", host, `{"allowlist":[{"ip":"example.com"}]}`},
		{"wildcard block without an allowlist", host, `{` + conntrack + `"blocklist":[{"ip":"0.0.0.0/0"}]}`},
		{"egress block of everything needs connection tracking", host, `{"egress_blocklist":[{"ip":"0.0.0.0/0"}]}`},
		{"egress block of everything on an object without exemptions", old, `{` + conntrack + `"egress_blocklist":[{"ip":"0.0.0.0/0"}]}`},
		{"port scopes are left out without support", host, scoped},
		{"port scopes join the allowlist with support", ports, scoped},
		{"a port-scan threshold above the limit is lowered", host, `{"config":{"port_scan":{"enabled":true,"window_ms":60000,"max_unique_ports":1000,"drop_on_detect":true}}}`},
	} {
		in := stateInput{Env: c.env, State: json.RawMessage(c.state)}
		cases = append(cases, golden.Case{Name: c.name, Input: in, Expected: checkState(t, in)})
	}
	golden.Check(t, "bundle", "state_checks", cases)
}
