package main

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/wafio/wafio-agent-host/internal/benchlab/lab"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// Profile names the firewall policy the fake control plane pushes.
const (
	// profileDefault is what a new host gets: everything on, nothing dropped.
	profileDefault = "default"
	// profileEnforce drops, with limits no probe reaches.
	profileEnforce = "enforce"
	// profileFlood drops what exceeds low per-source limits.
	profileFlood = "flood"
)

// fullConfig is the firewall configuration of a profile.
func fullConfig(profile string) (hostpolicy.FullConfigAPI, error) {
	cfg := hostpolicy.DefaultFullConfigAPI()
	switch profile {
	case profileDefault:
	case profileEnforce, profileFlood:
		cfg.Global.MonitorOnly = false
		cfg.Rate.DropOnLimit = true
		cfg.Anomaly.DropOnDetect = true
		cfg.Rate.MaxPPS, cfg.Rate.BurstPPS = 2_000_000_000, 1000
		cfg.Rate.MaxSynPPS, cfg.Rate.BurstSyn = 2_000_000_000, 1000
		if profile == profileFlood {
			cfg.Rate.MaxPPS, cfg.Rate.BurstPPS = 100, 50
			cfg.Rate.MaxSynPPS, cfg.Rate.BurstSyn = 50, 20
		}
	default:
		return cfg, fmt.Errorf("unknown profile %q", profile)
	}
	return cfg, nil
}

// stateBundle is the {"ebpf_state": ...} document the control plane pushes: the
// delivery defaults of a new host plus the profile's config and blocklist.
func stateBundle(profile string, block []string) ([]byte, error) {
	cfg, err := fullConfig(profile)
	if err != nil {
		return nil, err
	}
	blocklist := []map[string]any{}
	for _, ip := range block {
		blocklist = append(blocklist, map[string]any{"ip": ip, "added_at": time.Now().UTC().Format(time.RFC3339)})
	}
	return json.Marshal(map[string]any{"ebpf_state": map[string]any{
		"config":           cfg,
		"blocklist":        blocklist,
		"allowlist":        []any{},
		"geo_blocked":      []any{},
		"geo_mode":         "block",
		"port_policies":    []any{},
		"egress_blocklist": []any{},
		"port_policy_config": map[string]any{
			"enabled": false, "default_ingress": "allow", "default_egress": "allow",
		},
	}})
}

// policySet is the {"trace_policies": [...]} document for a named set.
func policySet(set string) ([]byte, error) {
	var pols []hostpolicy.EnforcementPolicy
	switch set {
	case "none":
	case "kill":
		pols = []hostpolicy.EnforcementPolicy{
			killPolicy(1, lab.KillUserPolicy, "openat", lab.KillTriggerPath, false),
			killPolicy(2, lab.KillKernPolicy, "memfd_create", "", true),
		}
	default:
		return nil, fmt.Errorf("unknown policy set %q", set)
	}
	if pols == nil {
		pols = []hostpolicy.EnforcementPolicy{}
	}
	return json.Marshal(map[string]any{"trace_policies": pols})
}

func killPolicy(id uint32, name, event, filename string, kernel bool) hostpolicy.EnforcementPolicy {
	return hostpolicy.EnforcementPolicy{
		ID: id, Name: name, Enabled: true,
		EventTypes: []string{event}, MinSeverity: "info",
		MatchFilename: filename, MatchCommMode: "word",
		Action: "kill", KillAcknowledged: true,
		KernelEnforce: kernel, KernelEnforceRequested: kernel,
	}
}
