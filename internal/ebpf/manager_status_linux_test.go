package ebpf

import (
	"encoding/json"
	"io"
	"log"
	"slices"
	"strings"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
)

func statusTestManager() *Manager {
	return NewManager(ManagerConfig{}, log.New(io.Discard, "", 0))
}

// The warnings of a manager with nothing attached, in the order the
// dashboard shows them.
func detachedWarnings() []string {
	return append(slices.Clone(BaselineCoverageNotes),
		"IPv6 egress filtering unavailable on attached object",
		"attached objects lack the reply and control-plane exemptions; egress Deny All and wildcard blocklists are refused",
		"TC ingress is not attached",
		"TC egress is not attached",
	)
}

func TestStatusOfAManagerThatNeverStarted(t *testing.T) {
	s := statusTestManager().Status()
	if s.Running || s.XDPAttached || s.TCIngress || s.TCEgress || s.LockoutExemptions || s.GeoAllowSupported || s.AllowlistPortsSupported {
		t.Fatalf("a manager that never started reports an attached program: %+v", s)
	}
	if s.Config != nil || s.PortPolicies != nil || s.Jail != nil || s.JailCount != 0 || s.MapSizing != nil || !s.StartedAt.IsZero() || s.UptimeSeconds != 0 || s.GeoMode != "" {
		t.Fatalf("live sections of a manager that never started: %+v", s)
	}
	if s.PinPath != "/sys/fs/bpf/wafio" || s.XDPMode != XDPModeAuto.String() {
		t.Fatalf("pin path %q, XDP mode %q", s.PinPath, s.XDPMode)
	}
	if !slices.Equal(s.CoverageWarnings, detachedWarnings()) {
		t.Fatalf("warnings\n got %q\nwant %q", s.CoverageWarnings, detachedWarnings())
	}
}

func TestStatusCoverageWarningsNameWhatTheObjectLacks(t *testing.T) {
	m := statusTestManager()
	m.xdpColl = &cebpf.Collection{}
	m.allowlistScopedSkipped = 3
	s := m.Status()
	want := append(slices.Clone(BaselineCoverageNotes),
		"IPv6 egress filtering unavailable on attached object",
		"attached objects lack the reply and control-plane exemptions; egress Deny All and wildcard blocklists are refused",
		"attached XDP object predates prefix IP lists; allowlist and blocklist changes are refused until the eBPF objects are updated",
		"3 port-scoped allowlist entries are not enforced: the attached XDP object predates allowlist port scopes; update the eBPF objects with the agent",
		"TC ingress is not attached",
		"TC egress is not attached",
	)
	if !slices.Equal(s.CoverageWarnings, want) || s.AllowlistScopedSkipped != 3 {
		t.Fatalf("warnings\n got %q\nwant %q", s.CoverageWarnings, want)
	}
}

func TestStatusOfARunningManagerWithoutMaps(t *testing.T) {
	m := statusTestManager()
	m.running = true
	m.startedAt = time.Now().Add(-time.Minute)
	s := m.Status()
	if !s.Running || s.StartedAt != m.startedAt || s.UptimeSeconds < 60 {
		t.Fatalf("running state: %+v", s)
	}
	if s.GeoMode != GeoModeBlock {
		t.Fatalf("geo mode %q, want %q for an object without geo config", s.GeoMode, GeoModeBlock)
	}
	if s.Config == nil || *s.Config != (FullConfigAPI{}) {
		t.Fatalf("config %+v", s.Config)
	}
	if s.PortPolicies == nil || s.PortPolicies.Count != 0 || s.PortPolicies.Policies == nil || len(s.PortPolicies.Policies) != 0 || s.PortPolicies.Config != (PortPolicyConfigAPI{}) {
		t.Fatalf("port policies %+v", s.PortPolicies)
	}
	if s.Jail != nil {
		t.Fatalf("jail %+v", s.Jail)
	}
	if !strings.HasPrefix(strings.Join(s.CoverageWarnings, "\n"), strings.Join(detachedWarnings(), "\n")) {
		t.Fatalf("warnings %q", s.CoverageWarnings)
	}
}

func TestPortPolicyConfigToAPI(t *testing.T) {
	for _, tc := range []struct {
		val  PortPolicyConfig
		want PortPolicyConfigAPI
	}{
		{PortPolicyConfig{}, PortPolicyConfigAPI{DefaultIngress: "allow", DefaultEgress: "allow"}},
		{PortPolicyConfig{Enabled: 1, DefaultIngress: 1}, PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"}},
		{PortPolicyConfig{DefaultEgress: 1}, PortPolicyConfigAPI{DefaultIngress: "allow", DefaultEgress: "deny"}},
		{PortPolicyConfig{Enabled: 7, DefaultIngress: 2, DefaultEgress: 2}, PortPolicyConfigAPI{Enabled: true, DefaultIngress: "allow", DefaultEgress: "allow"}},
		{PortPolicyConfig{Pad: 1 | 2<<8}, PortPolicyConfigAPI{DefaultIngress: "allow", DefaultEgress: "allow", OtherProtocolsIngress: "essential", OtherProtocolsEgress: "deny"}},
		{PortPolicyConfig{Pad: 1<<8 | 1<<16}, PortPolicyConfigAPI{DefaultIngress: "allow", DefaultEgress: "allow", OtherProtocolsEgress: "essential", ControlPlaneEgress: "agents_only"}},
		{PortPolicyConfig{Pad: 3 | 1<<8 | 2<<16}, PortPolicyConfigAPI{DefaultIngress: "allow", DefaultEgress: "allow", OtherProtocolsEgress: "essential"}},
	} {
		if got := portPolicyConfigToAPI(tc.val); got != tc.want {
			t.Errorf("%+v: got %+v, want %+v", tc.val, got, tc.want)
		}
	}
}

func TestPortActionName(t *testing.T) {
	for action, want := range map[uint32]string{0: "allow", 1: "drop", 2: "log", 3: "drop", 99: "drop"} {
		if got := portActionName(action); got != want {
			t.Errorf("action %d: got %q, want %q", action, got, want)
		}
	}
}

// The type of an ICMP message goes with the event of a policy that dropped it, type 0
// included. Other events do not carry it.
func TestEventICMPType(t *testing.T) {
	for _, tc := range []struct {
		name                string
		proto, reason, kind uint8
		want                string
	}{
		{"echo reply", 1, EventReasonPortPolicy, 0, `"icmp_type":0,`},
		{"icmpv6 echo request", 58, EventReasonPortPolicy, 128, `"icmp_type":128,`},
		{"type cut off", 1, EventReasonPortPolicy, 255, ""},
		{"gre", 47, EventReasonPortPolicy, 0, ""},
		{"rate limit", 1, EventReasonRateLimitPPS, 8, ""},
	} {
		ev := PerfEventData{Proto: tc.proto, Reason: tc.reason, TCPFlags: tc.kind}
		b, err := json.Marshal(ev.ToEvent())
		if err != nil {
			t.Fatal(err)
		}
		if got := string(b); strings.Contains(got, "icmp_type") != (tc.want != "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %s", tc.name, got)
		}
	}
}
