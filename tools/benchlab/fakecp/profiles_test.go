package main

import (
	"encoding/json"
	"testing"

	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

func TestKillPoliciesAreValid(t *testing.T) {
	raw, err := policySet("kill")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Policies []hostpolicy.EnforcementPolicy `json:"trace_policies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Policies) != 2 {
		t.Fatalf("want 2 policies, got %d", len(doc.Policies))
	}
	for _, p := range doc.Policies {
		if err := hostpolicy.ValidateEnforcementPolicy(p); err != nil {
			t.Errorf("policy %q: %v", p.Name, err)
		}
	}
}

func TestStateBundleCarriesBlocklist(t *testing.T) {
	raw, err := stateBundle("enforce", []string{"198.18.50.10"})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		State struct {
			Config    hostpolicy.FullConfigAPI `json:"config"`
			Blocklist []struct {
				IP string `json:"ip"`
			} `json:"blocklist"`
		} `json:"ebpf_state"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.State.Config.Global.MonitorOnly || len(doc.State.Blocklist) != 1 || doc.State.Blocklist[0].IP != "198.18.50.10" {
		t.Fatalf("unexpected state: %+v", doc.State)
	}
	if _, err := stateBundle("nonsense", nil); err == nil {
		t.Fatal("an unknown profile was accepted")
	}
}

func TestBatchID(t *testing.T) {
	if got := batchID([]byte(`{"batch_id":"abc123","events":[]}`)); got != "abc123" {
		t.Fatalf("batchID = %q", got)
	}
	if got := batchID([]byte(`{"events":[]}`)); got != "" {
		t.Fatalf("batchID without an id = %q", got)
	}
}
