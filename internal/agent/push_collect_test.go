package agent

import (
	"encoding/json"
	"testing"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
)

// With no manager the medium payload holds the host info and nothing else, with
// or without the connection snapshots and the rule-stats filter.
func TestCollectMediumWithoutManagers(t *testing.T) {
	pc := &PushClient{}
	for _, snapshots := range []bool{true, false} {
		for _, rules := range []*ruleStatsDelta{nil, {}} {
			payload := &PushPayload{}
			pc.collectMediumWith(payload, snapshots, rules)
			if payload.HostInfo == nil {
				t.Fatal("no host info")
			}
			if payload.EBPFStatus != nil || payload.TraceStatus != nil || payload.TraceStats != nil ||
				len(payload.Connections) != 0 || len(payload.Bandwidth) != 0 || payload.RuleStats != nil {
				t.Fatalf("snapshots=%v rules=%v: %+v", snapshots, rules, payload)
			}
		}
	}
}

// Managers that never started still report: their status says so, they hold no
// connections, and the rule stats exist with no lists.
func TestCollectMediumWithStoppedManagers(t *testing.T) {
	pc := NewPushClient("", "", wafebpf.NewManager(wafebpf.ManagerConfig{}, nil), wafebpf.NewTraceManager(wafebpf.TraceManagerConfig{}, nil))
	for _, snapshots := range []bool{true, false} {
		payload := &PushPayload{}
		pc.collectMediumWith(payload, snapshots, nil)
		for name, raw := range map[string]json.RawMessage{"ebpf status": payload.EBPFStatus, "trace status": payload.TraceStatus, "trace stats": payload.TraceStats} {
			var fields map[string]any
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatalf("snapshots=%v %s %q: %v", snapshots, name, raw, err)
			}
			if running, ok := fields["running"]; ok && running != false {
				t.Fatalf("%s says it runs: %q", name, raw)
			}
		}
		if len(payload.Connections) != 0 || len(payload.Bandwidth) != 0 {
			t.Fatalf("snapshots of a stopped manager: %+v", payload)
		}
		stats := payload.RuleStats
		if stats == nil || len(stats.Blocklist) != 0 || len(stats.Allowlist) != 0 || len(stats.PortPolicies) != 0 || len(stats.EgressBlocklist) != 0 || len(stats.TracePolicies) != 0 {
			t.Fatalf("rule stats %+v", stats)
		}
	}
}
