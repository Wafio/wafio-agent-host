package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// applyEBPFBundle is the single dispatcher for all BundleUpdate payloads
// received by the eBPF/host agent. It routes to the appropriate handler
// based on which top-level keys are present.
func applyEBPFBundle(bundleJSON []byte, generation int64) error {
	return applyEBPFBundleWith(bundleJSON, generation, true)
}

// applyEBPFBundleWith applies a bundle; save=true records an applied
// ebpf_state as the last good policy (false for the start-up restore).
func applyEBPFBundleWith(bundleJSON []byte, generation int64, save bool) (resultErr error) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(bundleJSON, &keys); err != nil {
		return err
	}
	if len(keys) == 0 {
		return fmt.Errorf("empty host bundle")
	}
	for kind := range keys {
		if kind != "trace_policies" && kind != "ebpf_state" {
			return fmt.Errorf("unsupported host bundle section %q", kind)
		}
	}
	var policies []wafebpf.EnforcementPolicy
	var state *ebpfDesiredState
	scopedSkipped := 0
	policyRaw, hasPolicies := keys["trace_policies"]
	if hasPolicies {
		if string(policyRaw) == "null" {
			return fmt.Errorf("trace_policies must be an array")
		}
		if err := json.Unmarshal(policyRaw, &policies); err != nil {
			return err
		}
		seen := make(map[uint32]bool)
		for i := range policies {
			// Mixed-version safety: a broad kill without kill_acknowledged is
			// applied as alert instead of failing the whole bundle (see
			// DowngradeUnacknowledgedBroadKill).
			if wafebpf.DowngradeUnacknowledgedBroadKill(&policies[i]) {
				log.Printf("[ebpf-grpc] trace policy id=%d %q: kill without narrowing match (UID 0, \"/\", bare system directories and terms under 3 characters do not narrow) and without kill_acknowledged; applied as alert", policies[i].ID, policies[i].Name)
			}
		}
		for _, p := range policies {
			if err := wafebpf.ValidateEnforcementPolicy(p); err != nil {
				return err
			}
			if p.ID == 0 || seen[p.ID] {
				return fmt.Errorf("invalid or duplicate policy identity")
			}
			seen[p.ID] = true
		}
		if ebpfGRPCTraceMgr == nil {
			return fmt.Errorf("runtime tracing unavailable")
		}
	}
	if raw, ok := keys["ebpf_state"]; ok {
		if string(raw) == "null" {
			return fmt.Errorf("ebpf_state must be an object")
		}
		state = &ebpfDesiredState{}
		if err := json.Unmarshal(raw, state); err != nil {
			return refuseApply(err)
		}
		normalizeEBPFState(state)
		// Port-scoped allowlist entries join the allowlist only when the
		// attached object matches scopes; otherwise they are left out before
		// the lockout check, so an entry this agent never enforces cannot
		// count as an escape hatch.
		scopedSkipped = mergeScopedAllowlist(state, allowlistPortsSupported())
		if err := validateEBPFState(state); err != nil {
			return refuseApply(err)
		}
	}
	var firewall *wafebpf.FirewallSnapshot
	var previousConfig *wafebpf.TraceConfigAPI
	var previousPolicies []wafebpf.EnforcementPolicy
	if state != nil && ebpfGRPCEBPFMgr != nil {
		var err error
		firewall, err = ebpfGRPCEBPFMgr.CaptureFirewallState()
		if err != nil {
			return err
		}
	}
	if state != nil && state.TraceConfig != nil && ebpfGRPCTraceMgr != nil {
		var err error
		previousConfig, err = ebpfGRPCTraceMgr.GetConfig()
		if err != nil {
			return err
		}
	}
	if hasPolicies {
		previousPolicies = ebpfGRPCTraceMgr.ListPolicies()
	}
	defer func() {
		if resultErr == nil {
			return
		}
		var rollbackErrors []error
		if firewall != nil {
			rollbackErrors = append(rollbackErrors, ebpfGRPCEBPFMgr.RestoreFirewallState(firewall))
		}
		if previousConfig != nil {
			rollbackErrors = append(rollbackErrors, ebpfGRPCTraceMgr.UpdateConfig(*previousConfig))
		}
		if hasPolicies {
			rollbackErrors = append(rollbackErrors, ebpfGRPCTraceMgr.ReplacePolicies(previousPolicies))
		}
		if err := errors.Join(rollbackErrors...); err != nil {
			resultErr = fmt.Errorf("apply failed: %w; rollback failed, state degraded: %v", resultErr, err)
		}
	}()
	if hasPolicies {
		if err := applyTracePoliciesFromBundle(policyRaw, policies); err != nil {
			return err
		}
	}
	if state != nil {
		if err := applyEBPFState(state); err != nil {
			return err
		}
		if mgr := ebpfGRPCEBPFMgr; mgr != nil {
			mgr.SetAllowlistScopedSkipped(scopedSkipped)
		}
		if save {
			saveLastGoodFirewall(keys["ebpf_state"], generation)
			restoredRelaxed.Store(false) // a push replaced the relaxed restore
			setPolicySource(policySourceInfo{Source: "live", Generation: generation})
		}
	}
	return nil
}

// applyTracePoliciesFromBundle applies a pre-parsed list of trace policies
// to the local PolicyEngine. Called from applyEBPFBundle.
func applyTracePoliciesFromBundle(_ json.RawMessage, policies []wafebpf.EnforcementPolicy) error {
	if ebpfGRPCTraceMgr == nil {
		return fmt.Errorf("runtime tracing unavailable")
	}
	return ebpfGRPCTraceMgr.ReplacePolicies(policies)
}
