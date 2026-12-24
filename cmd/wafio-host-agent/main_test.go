package main

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/agent"
	"github.com/wafio/wafio-cp-backend/shared/agentcore"
)

// The protected-process flags parse into the agent config and, being set,
// win over the environment.
func TestProtectedProcessFlags(t *testing.T) {
	saved := cfg
	t.Cleanup(func() { cfg = saved })

	fs := rootCmd.Flags()
	if err := fs.Parse([]string{
		"--" + flagProtectedProcesses, "nginx, haproxy",
		"--" + flagProtectedExePaths + "=/opt/acme/bin/agentd",
	}); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		agent.EnvProtectedProcesses:       "from-env",
		agent.EnvProtectedReplaceDefaults: "true",
	}
	err := cfg.LoadProtectedProcesses(func(k string) string { return env[k] }, agent.ProtectedFlagsSet{
		Names:           fs.Changed(flagProtectedProcesses),
		ExePaths:        fs.Changed(flagProtectedExePaths),
		ReplaceDefaults: fs.Changed(flagProtectedReplaceDefaults),
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"nginx", "haproxy"}; !slices.Equal(cfg.ProtectedProcessNames, want) {
		t.Errorf("names %q, want %q", cfg.ProtectedProcessNames, want)
	}
	if want := []string{"/opt/acme/bin/agentd"}; !slices.Equal(cfg.ProtectedExePaths, want) {
		t.Errorf("exe paths %q, want %q", cfg.ProtectedExePaths, want)
	}
	// The replace flag was not given, so the environment decides it.
	if !cfg.ProtectedReplaceDefaults {
		t.Error("replace-defaults env fallback not applied")
	}
}

// The help names the transport the agent uses: gRPC with mutual TLS, with HTTP
// push to --server-url only as the fallback. --agent-api-key stays declared so
// an old unit file starts, and its help says the control plane ignores it.
func TestHelpDescribesTheTransport(t *testing.T) {
	for _, want := range []string{"gRPC", "mutual TLS", "falls back to HTTP push to --server-url"} {
		if !strings.Contains(rootCmd.Long, want) {
			t.Errorf("long description lacks %q", want)
		}
	}
	if strings.Contains(rootCmd.Long, "HMAC") {
		t.Error("long description still names HMAC-authenticated HTTP")
	}
	fs := rootCmd.Flags()
	if f := fs.Lookup("server-url"); f == nil || !strings.Contains(f.Usage, "fallback") || strings.Contains(f.Usage, "enables telemetry push") {
		t.Errorf("--server-url help: %+v", f)
	}
	f := fs.Lookup("agent-api-key")
	if f == nil || f.Hidden || !strings.Contains(f.Usage, "DEPRECATED") || !strings.Contains(f.Usage, "ignores") {
		t.Errorf("--agent-api-key must stay declared and visible with a deprecation note: %+v", f)
	}
}

// fetch-data on the host agent downloads the GeoIP country database only: a
// WAF profile or another component is refused before anything is downloaded.
func TestHostFetchDataRefusesWAFComponents(t *testing.T) {
	savedProfile, savedOnly := hostFetchProfile, hostFetchOnly
	t.Cleanup(func() { hostFetchProfile, hostFetchOnly = savedProfile, savedOnly })

	for _, tc := range []struct{ profile, only string }{
		{"agent", ""},
		{"all", ""},
		{"host-agent", "crs"},
		{"host-agent", "geoip-country,malware"},
	} {
		hostFetchProfile, hostFetchOnly = tc.profile, tc.only
		if err := runHostFetchData(nil, nil); err == nil {
			t.Errorf("profile %q only %q: want an error", tc.profile, tc.only)
		}
	}
}

// --ebpf-map-scale parses into the agent config and, being set, wins over
// WAFIO_EBPF_MAP_SCALE; without it the environment decides.
func TestMapScaleFlagBeatsEnv(t *testing.T) {
	saved := cfg
	t.Cleanup(func() { cfg = saved })
	fs := rootCmd.Flags()
	t.Cleanup(func() {
		_ = fs.Set(flagMapScale, "auto")
		fs.Lookup(flagMapScale).Changed = false
	})
	t.Setenv(agent.EnvEBPFMapScale, "0.25")

	if err := cfg.LoadMapScale(os.Getenv, fs.Changed(flagMapScale)); err != nil || cfg.EBPFMapScale != "0.25" {
		t.Fatalf("env only: scale %q, error %v, want 0.25", cfg.EBPFMapScale, err)
	}
	if err := fs.Parse([]string{"--" + flagMapScale + "=0.5"}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.LoadMapScale(os.Getenv, fs.Changed(flagMapScale)); err != nil || cfg.EBPFMapScale != "0.5" {
		t.Fatalf("flag and env: scale %q, error %v, want 0.5", cfg.EBPFMapScale, err)
	}
}

// An invalid value stops the start before anything is loaded.
func TestInvalidMapScaleStopsTheStart(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("run stops on the OS check first")
	}
	saved := cfg
	t.Cleanup(func() { cfg = saved })
	t.Setenv(agent.EnvEBPFMapScale, "1.5")
	err := run(rootCmd, nil)
	want := `invalid --ebpf-map-scale "1.5" (or WAFIO_EBPF_MAP_SCALE): want auto or a number above 0 and at most 1`
	if err == nil || err.Error() != want {
		t.Fatalf("run returned %v, want %q", err, want)
	}
}

// A unit file written for a release that had BPF-LSM may still pass --lsm or
// --lsm-block-connect. The agent must start with it, so the flags stay
// declared, hidden from the help, and change nothing.
func TestRetiredLSMFlagsAreAccepted(t *testing.T) {
	saved := cfg
	t.Cleanup(func() { cfg = saved })

	fs := rootCmd.Flags()
	for _, name := range []string{"lsm", "lsm-block-connect"} {
		f := fs.Lookup(name)
		if f == nil || !f.Hidden || f.Deprecated == "" {
			t.Fatalf("--%s must stay declared, hidden and deprecated: %+v", name, f)
		}
	}
	before := cfg
	if err := fs.Parse([]string{"--lsm=false", "--lsm-block-connect", "--trace"}); err != nil {
		t.Fatalf("retired flags rejected: %v", err)
	}
	if !cfg.TraceEnabled {
		t.Error("a flag after the retired ones was not parsed")
	}
	cfg.TraceEnabled = before.TraceEnabled
	if !reflect.DeepEqual(cfg, before) {
		t.Errorf("retired flags changed the config: %+v, was %+v", cfg, before)
	}
}

// An empty setting is filled from the environment before the checks run, and a
// value given as a flag is kept. An invalid map scale stops run right after.
func TestRunFillsEmptySettingsFromTheEnvironment(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("run stops on the OS check first")
	}
	saved := cfg
	t.Cleanup(func() { cfg = saved })
	t.Setenv(agent.EnvEBPFMapScale, "1.5")
	for k, v := range map[string]string{
		"WAFIO_HOST_KEY":                "env-host-key",
		"WAFIO_AGENT_API_KEY":           "env-api-key",
		"WAFIO_SERVER_URL":              "http://cp.example",
		"WAFIO_AGENT_NAME":              "env-name",
		"WAFIO_GRPC_SERVER":             "cp.example:9090",
		"WAFIO_GRPC_SERVER_NAME":        "cp.example",
		"WAFIO_GRPC_CLIENT_CERT":        "/env/client.crt",
		"WAFIO_GRPC_CLIENT_KEY":         "/env/client.key",
		"WAFIO_GRPC_CA_CERT":            "/env/ca.crt",
		agentcore.EnvLocalAPITokenFile:  "/env/token",
		agentcore.EnvLocalAPITokenGroup: "env-group",
	} {
		t.Setenv(k, v)
	}
	cfg = agent.HostConfig{AgentName: "flag-name"}
	if err := run(rootCmd, nil); err == nil {
		t.Fatal("run went past the invalid map scale")
	}
	got := []string{
		cfg.HostKey, cfg.AgentAPIKey, cfg.ServerURL, cfg.AgentName, cfg.GRPCServer, cfg.GRPCServerName,
		cfg.GRPCClientCert, cfg.GRPCClientKey, cfg.GRPCCACert, cfg.LocalAPITokenFile, cfg.LocalAPITokenGroup,
	}
	want := []string{
		"env-host-key", "env-api-key", "http://cp.example", "flag-name", "cp.example:9090", "cp.example",
		"/env/client.crt", "/env/client.key", "/env/ca.crt", "/env/token", "env-group",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("settings after the fallbacks\n got %q\nwant %q", got, want)
	}
	if cfg.LocalAPITokenGroupByFlag {
		t.Error("a token group from the environment counts as a flag")
	}
	cfg = agent.HostConfig{LocalAPITokenGroup: "flag-group"}
	_ = run(rootCmd, nil)
	if !cfg.LocalAPITokenGroupByFlag || cfg.LocalAPITokenGroup != "flag-group" {
		t.Errorf("group flag: %q, by flag %t", cfg.LocalAPITokenGroup, cfg.LocalAPITokenGroupByFlag)
	}
}

// Without a flag or a variable the token file stays unset, so that RunHost
// picks the default.
func TestRunLeavesTheTokenFileUnset(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("run stops on the OS check first")
	}
	saved := cfg
	t.Cleanup(func() { cfg = saved })
	t.Setenv(agent.EnvEBPFMapScale, "1.5")
	t.Setenv(agentcore.EnvLocalAPITokenFile, "")
	cfg = agent.HostConfig{}
	_ = run(rootCmd, nil)
	if cfg.LocalAPITokenFile != "" {
		t.Fatalf("token file %q, want none", cfg.LocalAPITokenFile)
	}
}

// The root agent loads no object from a path relative to where it was started
// unless the operator names one.
func TestDefaultObjectPathsAreAbsolute(t *testing.T) {
	for _, name := range []string{"xdp-obj", "tc-obj", "trace-obj"} {
		if def := rootCmd.Flags().Lookup(name).DefValue; !filepath.IsAbs(def) {
			t.Errorf("--%s defaults to %q", name, def)
		}
	}
}

// Requiring https is off unless the flag or the environment asks for it.
func TestServerRequireHTTPSSetting(t *testing.T) {
	for env, want := range map[string]bool{"": false, "false": false, "true": true} {
		c := agent.DefaultHostConfig()
		if err := c.LoadServerRequireHTTPS(func(string) string { return env }, false); err != nil || c.ServerRequireHTTPS != want {
			t.Errorf("%q: %t, %v", env, c.ServerRequireHTTPS, err)
		}
	}
	if def := rootCmd.Flags().Lookup(flagServerRequireHTTPS).DefValue; def != "false" {
		t.Errorf("flag default %q", def)
	}
}
