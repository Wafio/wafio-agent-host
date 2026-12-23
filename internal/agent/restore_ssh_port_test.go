package agent

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// A saved policy that the check of the SSH port refuses is restored when it
// keeps open a port an SSH daemon is named on, or 22 when none is. A policy
// that is pushed is refused as before.
func TestSavedPolicyIsRestoredWhereTheSSHCheckGotStricter(t *testing.T) {
	detected, named := detectSSHPorts, namedSSHPorts
	t.Cleanup(func() { detectSSHPorts, namedSSHPorts = detected, named })
	detectSSHPorts = func() []uint16 { return []uint16{2222} }
	raw := json.RawMessage(`{"config":{"global":{"enabled":true,"enable_conntrack":true}},
		"port_policy_config":{"enabled":true,"default_ingress":"deny","default_egress":"allow"},
		"port_policies":[{"port":22,"proto":"tcp","direction":"ingress","action":"allow"}]}`)
	for _, tc := range []struct {
		name            string
		named           []uint16
		restored, fresh bool
	}{
		{"no daemon is named on a port", nil, true, false},
		{"a user's daemon on 22 beside the one on 2222", []uint16{22, 2222}, true, false},
		{"the daemon is on 2222 only", []uint16{2222}, false, false},
	} {
		namedSSHPorts = func() []uint16 { return tc.named }
		for restoring, want := range map[bool]bool{true: tc.restored, false: tc.fresh} {
			state, _, err := parseBundleState(raw, restoring)
			if (err == nil) != want {
				t.Errorf("%s, restoring=%t: %v", tc.name, restoring, err)
			}
			if err != nil {
				continue
			}
			// The apply checks the same state again, and logs what it returns.
			warnings, err := validateEBPFStateWith(state, currentFirewallEnv())
			if err != nil {
				t.Errorf("%s, restoring=%t, at the apply: %v", tc.name, restoring, err)
			}
			said := slices.ContainsFunc(warnings, func(w wafebpf.FirewallWarning) bool {
				return strings.Contains(w.Message, "saved firewall policy is restored")
			})
			if !said {
				t.Errorf("%s, restoring=%t: no warning about the restore in %v", tc.name, restoring, warnings)
			}
		}
	}
}

// A policy is judged on where SSH listens now, not on the cached ports.
func TestPolicyCheckReadsTheListenersAgain(t *testing.T) {
	forget, detect := forgetSSHPorts, detectSSHPorts
	t.Cleanup(func() { forgetSSHPorts, detectSSHPorts = forget, detect })
	port := uint16(22)
	forgetSSHPorts = func() { port = 2222 }
	detectSSHPorts = func() []uint16 { return []uint16{port} }
	if got := currentFirewallEnv().sshPorts; !slices.Equal(got, []uint16{2222}) {
		t.Errorf("SSH ports = %v, want the ones read after forgetting", got)
	}
}
