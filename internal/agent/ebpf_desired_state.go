package agent

import (
	"fmt"
	"log"
	"strings"
	"sync/atomic"
	"time"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
)

// ebpfDesiredState mirrors the server-side struct so we can unmarshal
// the desired_state blob pushed via BundleUpdate.
type ebpfDesiredState struct {
	Config    *wafebpf.FullConfigAPI   `json:"config,omitempty"`
	Blocklist []wafebpf.BlocklistEntry `json:"blocklist"`
	Allowlist []wafebpf.AllowlistEntry `json:"allowlist"`
	// AllowlistScoped: the port-scoped allowlist entries, a key of their own
	// so a host agent older than port scopes ignores them instead
	// of reading them as entries that allow every port.
	// mergeScopedAllowlist folds them into Allowlist before validation.
	AllowlistScoped []wafebpf.AllowlistEntry `json:"allowlist_scoped,omitempty"`
	GeoBlocked      []wafebpf.CountryEntry   `json:"geo_blocked"`
	// GeoMode "block" (absent: old control planes) or "allow"; GeoAllowed
	// the allow-mode countries, a key of its own so an agent older than
	// allow mode never reads them as blocked countries.
	GeoMode              string                         `json:"geo_mode,omitempty"`
	GeoAllowed           []string                       `json:"geo_allowed,omitempty"`
	GeoAllowAcknowledged bool                           `json:"geo_allow_acknowledged,omitempty"`
	PortPolicies         []wafebpf.PortPolicyAPI        `json:"port_policies"`
	PortPolicyConfig     *wafebpf.PortPolicyConfigAPI   `json:"port_policy_config,omitempty"`
	EgressBlocklist      []wafebpf.EgressBlocklistEntry `json:"egress_blocklist"`
	TraceConfig          *wafebpf.TraceConfigAPI        `json:"trace_config,omitempty"`
	// saved: this is the saved policy, being restored (restoreDespite).
	saved bool
}

// firewallEnv is what the lockout guard needs from the running host.
type firewallEnv struct {
	sshPorts         []uint16 // detected sshd listeners; empty = 22
	controlPlanePort uint16   // port of the configured control plane
	exemptions       bool     // attached objects carry the reply and control-plane exemptions
	// controlPlaneUnpinned: a control plane is configured but no endpoint
	// is pinned in the dataplane yet.
	controlPlaneUnpinned bool
	// geoAllow: the attached XDP object can enforce geo allow mode.
	geoAllow bool
	// allowlistPorts: the attached XDP object matches allowlist port scopes.
	allowlistPorts bool
	// acceptRefused judges a refused policy against the one in force; nil
	// without a firewall.
	acceptRefused func(wafebpf.FirewallSafetyInput, bool, error) ([]wafebpf.FirewallWarning, error)
}

// The SSH ports of the running host; replaced in tests.
var (
	detectSSHPorts = wafebpf.DetectSSHDPorts
	namedSSHPorts  = wafebpf.NamedSSHPorts
	forgetSSHPorts = wafebpf.ForgetSSHPorts
)

// hostControlPlane is the configured gRPC address of the control plane.
var hostControlPlane atomic.Pointer[string]

func currentFirewallEnv() firewallEnv {
	cfg := streamConfig()
	mgr := runningFirewall()
	forgetSSHPorts()
	env := firewallEnv{sshPorts: detectSSHPorts()}
	// The warnings name the port of whatever this agent reaches its control
	// plane by, known also before the stream is set up.
	server := hostControlPlane.Load()
	if push := pushFallbackServer.Load(); push != nil {
		server = push
	} else if cfg != nil {
		server = &cfg.serverAddr
	}
	if server != nil {
		if _, port, err := agentcore.SplitControlPlaneAddr(*server); err == nil {
			env.controlPlanePort = port
		}
	}
	if mgr != nil {
		env.exemptions = mgr.HostFirewallEnv().Exemptions
		env.geoAllow = mgr.GeoAllowSupported()
		env.allowlistPorts = mgr.AllowlistPortsSupported()
		env.acceptRefused = mgr.AcceptRefusedSSH
	}
	env.controlPlaneUnpinned = cfg != nil && pinnedCPEndpoints.Load() == nil
	return env
}

// mergeScopedAllowlist folds the port-scoped allowlist entries (the
// allowlist_scoped key, and any entry with ports under allowlist) into
// s.Allowlist when the attached object matches scopes. Without that, every
// scoped entry is left out and counted (allowlist_scoped_skipped): such an
// entry is never written as one that allows every port, and it cannot
// satisfy the lockout check. An entry under allowlist_scoped without ports
// is malformed and dropped (an older agent never enforces it either).
func mergeScopedAllowlist(s *ebpfDesiredState, supported bool) (skipped int) {
	if s.Allowlist == nil && len(s.AllowlistScoped) == 0 {
		return 0
	}
	full := make([]wafebpf.AllowlistEntry, 0, len(s.Allowlist))
	var scoped []wafebpf.AllowlistEntry
	for _, e := range s.Allowlist {
		if len(e.Ports) > 0 {
			scoped = append(scoped, e)
		} else {
			full = append(full, e)
		}
	}
	malformed := 0
	for _, e := range s.AllowlistScoped {
		if len(e.Ports) == 0 {
			malformed++
			continue
		}
		scoped = append(scoped, e)
	}
	s.AllowlistScoped = nil
	if malformed > 0 {
		log.Printf("[ebpf-grpc] %d allowlist_scoped entries without ports ignored", malformed)
	}
	if supported {
		s.Allowlist = append(full, scoped...)
		return malformed
	}
	s.Allowlist = full
	if len(scoped) > 0 {
		log.Printf("[ebpf-grpc] allowlist_scoped_skipped=%d: the attached XDP object does not match allowlist port scopes; port-scoped entries are not enforced (update the eBPF objects with the agent)", len(scoped))
	}
	return len(scoped) + malformed
}

// validateEBPFState checks representability and the lockout guard before
// any live map is changed.
func validateEBPFState(s *ebpfDesiredState) error {
	_, err := validateEBPFStateWith(s, currentFirewallEnv())
	return err
}

// validateEBPFStateWith runs the checks against an explicit host
// environment (tests) and returns the lockout-check warnings.
func validateEBPFStateWith(s *ebpfDesiredState, env firewallEnv) ([]wafebpf.FirewallWarning, error) {
	in := wafebpf.FirewallSafetyInput{
		Config:               s.Config,
		PortPolicyConfig:     s.PortPolicyConfig,
		PortPolicies:         s.PortPolicies,
		Blocklist:            s.Blocklist,
		Allowlist:            s.Allowlist,
		EgressBlocklist:      s.EgressBlocklist,
		SSHPorts:             env.sshPorts,
		ControlPlanePort:     env.controlPlanePort,
		ControlPlaneUnpinned: env.controlPlaneUnpinned,
		GeoMode:              s.GeoMode,
		GeoAllowed:           s.GeoAllowed,
		GeoAllowAcknowledged: s.GeoAllowAcknowledged,
	}
	// Same guard as the control plane and the local API; objects
	// without the exemptions refuse states that need them.
	warnings, err := wafebpf.ValidateHostFirewall(in, env.exemptions)
	switch {
	case err == nil:
	case s.saved:
		warnings, err = restoreDespite(in, env.exemptions, err)
	case env.acceptRefused != nil:
		warnings, err = env.acceptRefused(in, env.exemptions, err)
	}
	if err != nil {
		return nil, err
	}
	if err := validateEBPFRepresentable(s); err != nil {
		return nil, err
	}
	return warnings, nil
}

// restoreDespite is the check of a saved policy that was refused with refusal.
// The policy was in force, so it is restored all the same when it keeps open a
// port that a process named sshd or dropbear listens on (22 when none does):
// the check of the SSH port must not leave the host without a firewall.
func restoreDespite(in wafebpf.FirewallSafetyInput, exemptions bool, refusal error) ([]wafebpf.FirewallWarning, error) {
	code, _ := wafebpf.FirewallErrorCode(refusal)
	if code != "SSH_ALLOW_REQUIRED" && code != "WILDCARD_BLOCK_NEEDS_ALLOWLIST" {
		return nil, refusal
	}
	in.SSHPorts = namedSSHPorts()
	warnings, err := wafebpf.ValidateHostFirewall(in, exemptions)
	if err != nil {
		return nil, refusal
	}
	// The apply logs it: the parse runs the same check and drops the warnings.
	return append(warnings, wafebpf.FirewallWarning{Code: code, Message: "the saved firewall policy is restored, though it does not open the port SSH is found on now; allow that port in the policy: " + refusal.Error()}), nil
}

// normalizeEBPFState rewrites values an older control plane may still
// deliver into the form this agent enforces: a port-scan threshold above the
// dataplane limit becomes the limit instead of refusing the bundle.
func normalizeEBPFState(s *ebpfDesiredState) {
	if s.Config != nil && wafebpf.NormalizePortScanConfig(&s.Config.PortScan) {
		log.Printf("[ebpf-grpc] port-scan threshold above %d unique ports lowered to %d and set to log only (the dataplane tracks at most %d ports and only ever logged such a threshold)",
			wafebpf.MaxPortScanUniquePorts, wafebpf.MaxPortScanUniquePorts, wafebpf.MaxPortScanUniquePorts)
	}
}

// validateEBPFRepresentable checks that every value fits the BPF maps.
func validateEBPFRepresentable(s *ebpfDesiredState) error {
	if s.Config != nil {
		if err := wafebpf.ValidateRateConfig(s.Config.Rate); err != nil {
			return err
		}
		if err := wafebpf.ValidatePortScanConfig(s.Config.PortScan); err != nil {
			return err
		}
	}
	if len(s.PortPolicies) > 4096 {
		return fmt.Errorf("port policy snapshot exceeds map capacity")
	}
	if s.TraceConfig != nil {
		if err := wafebpf.ValidateTraceConfig(*s.TraceConfig); err != nil {
			return err
		}
	}
	for _, list := range []struct {
		ips   []string
		limit int
	}{
		{func() []string {
			var ips []string
			for _, e := range s.Blocklist {
				ips = append(ips, e.IP)
			}
			return ips
		}(), 100000},
		{func() []string {
			var ips []string
			for _, e := range s.Allowlist {
				ips = append(ips, e.IP)
			}
			return ips
		}(), 10000},
		{func() []string {
			var ips []string
			for _, e := range s.EgressBlocklist {
				ips = append(ips, e.IP)
			}
			return ips
		}(), 100000},
	} {
		// Prefixes are stored natively: count map entries, not
		// addresses. A list that does not fit is refused here, before any
		// map changes (no map evicts an operator entry to make room).
		if _, err := wafebpf.CountIPListPrefixes(list.ips, list.limit); err != nil {
			return err
		}
	}
	egress := make([]string, 0, len(s.EgressBlocklist))
	for _, e := range s.EgressBlocklist {
		egress = append(egress, e.IP)
	}
	return wafebpf.ValidateEgressBlocklistCapacity(egress)
}

// applyTraceConfig hands the trace settings of a snapshot to the tracer. A host
// whose tracing is off or did not start still takes the firewall part: refusing
// the snapshot would leave it without its firewall policy.
func applyTraceConfig(cfg *wafebpf.TraceConfigAPI) error {
	switch {
	case cfg == nil:
		return nil
	case ebpfGRPCTraceMgr != nil:
		return ebpfGRPCTraceMgr.UpdateConfig(*cfg)
	case ebpfGRPCEBPFMgr == nil:
		return fmt.Errorf("runtime tracing unavailable")
	}
	log.Printf("[ebpf-grpc] trace settings skipped: runtime tracing is not running")
	return nil
}

// applyEBPFState applies a full desired-state snapshot to the running eBPF
// manager. Failure is reported to the control plane; multi-map replacement
// is not atomic and a failed acknowledgement may represent partial application.
func applyEBPFState(s *ebpfDesiredState) error {
	// Same lock as local API firewall writes: neither lands between
	// the other's lockout check and its apply.
	defer wafebpf.LockFirewallWrites()()
	env := currentFirewallEnv()
	warnings, err := validateEBPFStateWith(s, env)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		log.Printf("[ebpf-grpc] firewall lockout check: %s: %s", w.Code, w.Message)
	}
	// The geo plan is resolved (ranges read and checked against the tries'
	// capacity) before any map is written; geo applies last and degrades
	// alone (planGeo, applyGeoState).
	var resolver geoRangeResolver
	if enricher := currentGeoEnricher(); enricher != nil {
		resolver = enricher
	}
	geo := planGeo(s, env, resolver)
	if err := applyTraceConfig(s.TraceConfig); err != nil {
		return err
	}

	mgr := runningFirewall()
	if mgr == nil {
		if s.Config != nil || s.Blocklist != nil || s.Allowlist != nil || s.GeoBlocked != nil || s.PortPolicies != nil || s.PortPolicyConfig != nil || s.EgressBlocklist != nil {
			return fmt.Errorf("firewall unavailable")
		}
		return nil
	}

	for _, entry := range s.EgressBlocklist {
		if strings.Contains(entry.IP, ":") && !mgr.Status().EgressIPv6Supported {
			return fmt.Errorf("IPv6 egress filtering unavailable on attached object")
		}
	}
	// Connection tracking is NOT cleared on apply. Clearing it cut
	// every open connection under ingress Deny All, the agent's own stream
	// included. Stale entries cannot override a new policy: specific
	// IP/subnet blocks and explicit port rules are evaluated before the
	// reply bypass in XDP, and TC applies the egress filter to every packet
	// of a flow this host opened. Entries only keep already-open flows
	// alive under a new default deny or wildcard block, and expire after
	// 300 s (TCP) / 30 s (UDP) without outbound traffic.

	if s.Config != nil {
		if err := mgr.UpdateFullConfig(*s.Config); err != nil {
			return err
		}
	}

	// IP lists: a diff, never delete-all + re-add. Allowlist additions
	// and changes first, then blocklist and egress ones, stale blocks next
	// and stale allowlist entries last; an entry that stays is never absent.
	if err := wafebpf.ReplaceIPLists(mgr, wafebpf.IPListUpdate{
		Allow:  s.Allowlist,
		Block:  s.Blocklist,
		Egress: s.EgressBlocklist,
	}, time.Now()); err != nil {
		return err
	}

	// Port policies: replace all.
	// The rule table MUST land before the deny switch below: a restart
	// re-applies the full snapshot, and if the config (enabled +
	// default_ingress=deny) went live ahead of the allow rules, every
	// inbound packet, including the allow-listed ports, is dropped until
	// the next successful push. Rules first, switch last. The swap itself
	// never removes a rule that stays: removing every rule and
	// adding the set back left the default deny on with no allow rules for
	// the length of the push.
	if s.PortPolicies != nil {
		if err := mgr.ReplacePortPolicies(s.PortPolicies); err != nil {
			return err
		}
	}

	// The port policy config is applied only after the rule table is populated.
	if s.PortPolicyConfig != nil {
		if err := mgr.UpdatePortPolicyConfig(*s.PortPolicyConfig); err != nil {
			return err
		}
	}

	// Geo last: no later step can fail and roll it back, and a geo failure
	// degrades geo only (it never fails the bundle).
	applyGeoState(mgr, geo, attachedSubnetsOf(mgr))
	return nil
}
