package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// rearmXDP and setKillBlocking are replaced in tests.
var (
	rearmXDP        = (*wafebpf.Manager).RearmXDP
	setKillBlocking = (*wafebpf.TraceManager).SetKillBlocking
)

// applyEBPFBundle is the single dispatcher for all BundleUpdate payloads
// received by the eBPF/host agent. It routes to the appropriate handler
// based on which top-level keys are present.
func applyEBPFBundle(bundleJSON []byte, generation int64) error {
	// A firewall that is starting late gets its saved policy first.
	firewallStartMu.Lock()
	defer firewallStartMu.Unlock()
	return applyEBPFBundleWith(bundleJSON, generation, true)
}

// applyEBPFBundleWith applies a bundle; save=true records an applied
// ebpf_state as the last good policy (false for the start-up restore).
func applyEBPFBundleWith(bundleJSON []byte, generation int64, save bool) (resultErr error) {
	keys, err := parseHostBundleSections(bundleJSON)
	if err != nil {
		return err
	}
	var policies []wafebpf.EnforcementPolicy
	var state *ebpfDesiredState
	scopedSkipped := 0
	policyRaw, hasPolicies := keys["trace_policies"]
	// The choice goes in first, so that a refused policy set does not hold back an
	// "off". Policies pushed without it mean that nobody chose.
	if raw, ok := keys["kill_blocking"]; ok || hasPolicies {
		var choice *bool
		if ok {
			if err := json.Unmarshal(raw, &choice); err != nil || choice == nil {
				return fmt.Errorf("kill_blocking must be true or false")
			}
		}
		if ebpfGRPCTraceMgr != nil {
			setKillBlocking(ebpfGRPCTraceMgr, choice)
		}
	}
	if hasPolicies {
		if policies, err = parseBundlePolicies(policyRaw); err != nil {
			return err
		}
		if ebpfGRPCTraceMgr == nil {
			return fmt.Errorf("runtime tracing unavailable")
		}
	}
	if raw, ok := keys["ebpf_state"]; ok {
		if state, scopedSkipped, err = parseBundleState(raw, !save); err != nil {
			// A refused firewall part does not take the trace policies with it.
			if hasPolicies {
				err = errors.Join(err, applyTracePoliciesFromBundle(policies))
			}
			return err
		}
	}
	rollback, err := captureHostRollback(state, hasPolicies)
	if err != nil {
		return err
	}
	defer func() {
		if resultErr == nil {
			return
		}
		if err := rollback(); err != nil {
			resultErr = fmt.Errorf("apply failed: %w; rollback failed, state degraded: %v", resultErr, err)
		}
	}()
	if hasPolicies {
		if err := applyTracePoliciesFromBundle(policies); err != nil {
			return err
		}
	}
	if state != nil {
		if err := applyEBPFState(state); err != nil {
			return err
		}
		if mgr := ebpfGRPCEBPFMgr; mgr != nil {
			mgr.SetAllowlistScopedSkipped(scopedSkipped)
			rearmXDP(mgr)
		}
		if save {
			saveLastGoodFirewall(keys["ebpf_state"], generation)
			restoredRelaxed.Store(false) // a push replaced the relaxed restore
			setPolicySource(policySourceInfo{Source: "live", Generation: generation})
		}
	}
	return nil
}

// parseHostBundleSections splits a bundle into its top-level sections and
// refuses an empty bundle or a section this agent does not know.
func parseHostBundleSections(bundleJSON []byte) (map[string]json.RawMessage, error) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(bundleJSON, &keys); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("empty host bundle")
	}
	for kind := range keys {
		if kind != "trace_policies" && kind != "kill_blocking" && kind != "ebpf_state" {
			return nil, fmt.Errorf("unsupported host bundle section %q", kind)
		}
	}
	return keys, nil
}

// parseBundlePolicies decodes and validates the trace_policies section before
// anything is applied.
func parseBundlePolicies(raw json.RawMessage) ([]wafebpf.EnforcementPolicy, error) {
	if string(raw) == "null" {
		return nil, fmt.Errorf("trace_policies must be an array")
	}
	var policies []wafebpf.EnforcementPolicy
	if err := json.Unmarshal(raw, &policies); err != nil {
		return nil, err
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
			return nil, err
		}
		if p.ID == 0 || seen[p.ID] {
			return nil, fmt.Errorf("invalid or duplicate policy identity")
		}
		seen[p.ID] = true
	}
	return policies, nil
}

// parseBundleState decodes and validates the ebpf_state section before
// anything is applied. skipped counts the port-scoped allowlist entries this
// agent leaves out. restoring: the section is the saved policy.
func parseBundleState(raw json.RawMessage, restoring bool) (state *ebpfDesiredState, skipped int, err error) {
	if string(raw) == "null" {
		return nil, 0, fmt.Errorf("ebpf_state must be an object")
	}
	state = &ebpfDesiredState{}
	if err := json.Unmarshal(raw, state); err != nil {
		return nil, 0, refuseApply(err)
	}
	normalizeEBPFState(state)
	// Port-scoped allowlist entries join the allowlist only when the
	// attached object matches scopes; otherwise they are left out before
	// the lockout check, so an entry this agent never enforces cannot
	// count as an escape hatch.
	skipped = mergeScopedAllowlist(state, allowlistPortsSupported())
	state.saved = restoring
	if err := validateEBPFState(state); err != nil {
		return nil, 0, refuseApply(err)
	}
	return state, skipped, nil
}

// captureHostRollback reads what a failed apply puts back: the firewall maps,
// the trace config and the trace policies, each only when the bundle changes
// it. The returned function restores them and joins what failed.
func captureHostRollback(state *ebpfDesiredState, hasPolicies bool) (func() error, error) {
	var firewall *wafebpf.FirewallSnapshot
	var previousConfig *wafebpf.TraceConfigAPI
	var previousPolicies []wafebpf.EnforcementPolicy
	var err error
	if state != nil && runningFirewall() != nil {
		if firewall, err = ebpfGRPCEBPFMgr.CaptureFirewallState(); err != nil {
			return nil, err
		}
	}
	if state != nil && state.TraceConfig != nil && ebpfGRPCTraceMgr != nil {
		if previousConfig, err = ebpfGRPCTraceMgr.GetConfig(); err != nil {
			return nil, err
		}
	}
	if hasPolicies {
		previousPolicies = ebpfGRPCTraceMgr.ListPolicies()
	}
	return func() error {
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
		return errors.Join(rollbackErrors...)
	}, nil
}

// applyTracePoliciesFromBundle applies a pre-parsed list of trace policies
// to the local PolicyEngine.
func applyTracePoliciesFromBundle(policies []wafebpf.EnforcementPolicy) error {
	if ebpfGRPCTraceMgr == nil {
		return fmt.Errorf("runtime tracing unavailable")
	}
	return ebpfGRPCTraceMgr.ReplacePolicies(policies)
}
