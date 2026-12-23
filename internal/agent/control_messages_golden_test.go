//go:build linux

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/agentcore"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

func TestGoldenHandshake(t *testing.T) {
	version, source := AgentVersion, currentPolicySource.Load()
	t.Cleanup(func() {
		AgentVersion = version
		currentPolicySource.Store(source)
	})
	AgentVersion = "1.2.3"
	type input struct {
		AgentVersion string            `json:"agent_version"`
		AgentName    string            `json:"agent_name"`
		Hostname     string            `json:"hostname"`
		HostKey      string            `json:"host_key"`
		PolicySource *policySourceInfo `json:"policy_source"`
	}
	type hello struct {
		AgentName    string   `json:"agent_name"`
		AgentVersion string   `json:"agent_version"`
		Hostname     string   `json:"hostname"`
		HostKey      string   `json:"host_key"`
		Features     []string `json:"features"`
	}
	type expected struct {
		Hello hello   `json:"hello"`
		Ack   ackView `json:"ack"`
	}
	var cases []golden.Case
	for _, c := range []struct {
		name   string
		source *policySourceInfo
	}{
		{"nothing applied yet", nil},
		{"saved policy", &policySourceInfo{Source: "saved", Generation: 9007199254740993, SavedAt: goldenTime}},
		{"saved policy with DNS allowed", &policySourceInfo{Source: "saved", Generation: 4, SavedAt: goldenTime.Add(time.Nanosecond), DNSRelaxed: true}},
		{"live policy", &policySourceInfo{Source: "live", Generation: 12}},
		{"saved policy without a generation", &policySourceInfo{Source: "saved"}},
	} {
		currentPolicySource.Store(c.source)
		sent := sentMessages(func(send func(*agentv1.AgentMessage) error) {
			cfg := &ebpfGRPCStreamConfig{agentName: "edge-1", hostname: "edge-1.example", hostKey: "host-key"}
			if err := sendEBPFHandshake(send, cfg); err != nil {
				t.Fatal(err)
			}
		})
		if len(sent) != 2 {
			t.Fatalf("handshake sent %d messages", len(sent))
		}
		h := sent[0].GetHello()
		cases = append(cases, golden.Case{Name: c.name,
			Input: input{AgentVersion, "edge-1", "edge-1.example", "host-key", c.source},
			Expected: expected{
				Hello: hello{h.GetAgentName(), h.GetAgentVersion(), h.GetHostname(), h.GetHostKey(), h.GetFeatures()},
				Ack:   viewAck(sent[1].GetAck()),
			}})
	}
	golden.Check(t, "control", "handshake", cases)
}

// secDataInput is the security data on disk; paths start at $DIR.
type secDataInput struct {
	Files          map[string]string `json:"files,omitempty"`
	ComponentPaths map[string]string `json:"component_paths,omitempty"`
}

func secDataStatus(t *testing.T, in secDataInput) map[string]any {
	t.Helper()
	dir := t.TempDir()
	for name, content := range in.Files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, goldenTime, goldenTime); err != nil {
			t.Fatal(err)
		}
	}
	paths := map[string]string{}
	for comp, path := range in.ComponentPaths {
		paths[comp] = strings.Replace(path, "$DIR", dir, 1)
	}
	ebpfGRPCMu.Lock()
	ebpfGRPCSecDataDir, ebpfComponentPaths = dir, paths
	ebpfGRPCMu.Unlock()
	sent := sentMessages(reportHostSecurityDataStatus)
	if len(sent) != 1 {
		t.Fatalf("sent %d messages", len(sent))
	}
	ack := viewAck(sent[0].GetAck())
	status := json.RawMessage(strings.ReplaceAll(ack.Error, dir, "$DIR"))
	return map[string]any{"command_id": ack.CommandID, "ok": ack.Ok, "status": status}
}

func TestGoldenSecDataStatus(t *testing.T) {
	ebpfGRPCMu.Lock()
	dir, paths := ebpfGRPCSecDataDir, ebpfComponentPaths
	ebpfGRPCMu.Unlock()
	t.Cleanup(func() {
		ebpfGRPCMu.Lock()
		defer ebpfGRPCMu.Unlock()
		ebpfGRPCSecDataDir, ebpfComponentPaths = dir, paths
	})
	country := map[string]string{"geoip/country.mmdb": "0123456789"}
	var cases []golden.Case
	for _, c := range []struct {
		name string
		in   secDataInput
	}{
		{"country dataset missing", secDataInput{}},
		{"country dataset installed", secDataInput{Files: country}},
		{"a configured path replaces the default", secDataInput{Files: country,
			ComponentPaths: map[string]string{"geoip-country": "$DIR/elsewhere.mmdb"}}},
		{"an empty configured path keeps the default", secDataInput{Files: country,
			ComponentPaths: map[string]string{"geoip-country": ""}}},
		{"another configured component is reported too", secDataInput{
			ComponentPaths: map[string]string{"geoip-asn": "$DIR/asn.mmdb"}}},
	} {
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: secDataStatus(t, c.in)})
	}
	golden.Check(t, "host-agent", "secdata_status", cases)
}

func TestGoldenHostInfoMessage(t *testing.T) {
	type identity struct {
		AgentKind    string `json:"agent_kind"`
		AgentVersion string `json:"agent_version"`
		TimeSet      bool   `json:"unix_time_set"`
	}
	sent := sentMessages(sendHostInfoHeartbeat)
	if len(sent) != 1 {
		t.Fatalf("sent %d messages", len(sent))
	}
	var info agentcore.HostInfo
	if err := json.Unmarshal(sent[0].GetHeartbeat().GetHostInfoJson(), &info); err != nil {
		t.Fatal(err)
	}
	minimal := agentcore.HostInfo{Hostname: "edge-1", OS: "linux", Arch: "amd64", CPUCount: 2,
		AgentKind: "ebpf", AgentVersion: AgentVersion, SSHPorts: []uint16{22, 2222}, FirewallFeatures: []string{"geo_allow", "allowlist_ports"}}
	cases := []golden.Case{
		{Name: "heartbeat identity", Input: "the running host",
			Expected: identity{info.AgentKind, info.AgentVersion, sent[0].GetHeartbeat().GetUnixTime() > 0}},
		{Name: "host info with few facts", Input: minimal, Expected: minimal},
		{Name: "host info with every fact", Input: filled[agentcore.HostInfo](), Expected: filled[agentcore.HostInfo]()},
	}
	golden.Check(t, "control", "host_info", cases)
}
