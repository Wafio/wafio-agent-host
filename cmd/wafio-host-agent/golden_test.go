package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/wafio/wafio-agent-host/internal/golden"
)

// The test binary runs itself as the agent's command, so that each case starts with untouched flags and gives the real
// exit code and streams.
const (
	// commandEnv selects the flags of the command: "now", or "next" with those of the Rust agent.
	commandEnv = "WAFIO_GOLDEN_COMMAND"
	resultEnv  = "WAFIO_GOLDEN_RESULT"
)

// stopEnv stops a run after its settings are resolved: a metrics address off the loopback fails the start right before
// anything is loaded.
const stopEnv, stopValue = "WAFIO_METRICS_ADDR", "0.0.0.0:1"

func TestMain(m *testing.M) {
	mode := os.Getenv(commandEnv)
	if mode == "" {
		os.Exit(m.Run())
	}
	if mode == "next" {
		declareRustCommand()
	}
	log.SetOutput(io.Discard)
	rootCmd.SetArgs(os.Args[1:])
	err := rootCmd.Execute()
	data, jerr := json.Marshal(commandResult{settingsNow(), usageTexts(rootCmd)})
	if jerr != nil || os.WriteFile(os.Getenv(resultEnv), data, 0o600) != nil {
		os.Exit(3)
	}
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

type commandResult struct {
	Settings commandSettings   `json:"settings"`
	Usage    map[string]string `json:"usage"`
}

// usageTexts are the flag lists cobra prints after an error. The help cases hold them in full.
func usageTexts(c *cobra.Command) map[string]string {
	out := map[string]string{c.CommandPath(): c.UsageString()}
	for _, sub := range c.Commands() {
		maps.Copy(out, usageTexts(sub))
	}
	return out
}

// declareRustCommand gives the command the flags and defaults the Rust agent has and this one does not yet.
func declareRustCommand() {
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	flags := rootCmd.Flags()
	for name, object := range map[string]string{"xdp-obj": "wafio_xdp.o", "tc-obj": "wafio_tc.o", "trace-obj": "wafio_trace.o"} {
		f := flags.Lookup(name)
		f.DefValue = "/etc/wafio/ebpf/" + object
		if err := f.Value.Set(f.DefValue); err != nil {
			panic(err)
		}
	}
	// The Rust agent sends telemetry over the gRPC stream only.
	rootCmd.Long = strings.Replace(rootCmd.Long, `Without a complete gRPC setup, or when
the stream cannot start, it falls back to HTTP push to --server-url,
authenticated by --host-key.`, `Without a complete gRPC setup it sends no
telemetry.`, 1)
	for name, usage := range map[string]string{
		"server-url":    "no longer used: telemetry goes over the gRPC stream only; kept so old unit files still start",
		"host-key":      "WAFio Host Key (wafh_...) issued in the web panel; identifies the host on the gRPC stream",
		"agent-api-key": "DEPRECATED: the control plane ignores it; kept so old unit files still start",
	} {
		flags.Lookup(name).Usage = usage
	}
	flags.String("local-api-jail-token-group", "",
		"group allowed to read host-agent-jail.token (beside the token file), which authorizes the jail push alone (default: --local-api-token-group; env WAFIO_LOCAL_API_JAIL_TOKEN_GROUP)")
	flags.Bool("server-require-https", false,
		"no longer used; kept so old unit files still start (env WAFIO_SERVER_REQUIRE_HTTPS)")
}

type commandSettings struct {
	Listen          string   `json:"listen"`
	Firewall        bool     `json:"ebpf"`
	Interface       string   `json:"interface"`
	XDPObject       string   `json:"xdp_obj"`
	TCObject        string   `json:"tc_obj"`
	PinPath         string   `json:"pin_path"`
	XDPMode         string   `json:"xdp_mode"`
	MapScale        string   `json:"map_scale"`
	Trace           bool     `json:"trace"`
	TraceObject     string   `json:"trace_obj"`
	LSMDeny         bool     `json:"lsm_deny"`
	ProtectedNames  []string `json:"protected_processes"`
	ProtectedPaths  []string `json:"protected_exe_paths"`
	ReplaceDefaults bool     `json:"protected_replace_defaults"`
	ServerURL       string   `json:"server_url"`
	HostKey         string   `json:"host_key"`
	AgentAPIKey     string   `json:"agent_api_key"`
	AgentName       string   `json:"agent_name"`
	GeoIPFlag       string   `json:"geoip_db"`
	GRPCServer      string   `json:"grpc_server"`
	GRPCServerName  string   `json:"grpc_server_name"`
	GRPCClientCert  string   `json:"grpc_client_cert"`
	GRPCClientKey   string   `json:"grpc_client_key"`
	GRPCCACert      string   `json:"grpc_ca_cert"`
	TokenFile       string   `json:"local_api_token_file"`
	TokenGroup      string   `json:"local_api_token_group"`
}

func settingsNow() commandSettings {
	return commandSettings{
		cfg.ListenAddr, cfg.EBPFEnabled, cfg.EBPFInterface, cfg.EBPFXDPObject, cfg.EBPFTCObject, cfg.EBPFPinPath,
		cfg.EBPFXDPMode, cfg.EBPFMapScale, cfg.TraceEnabled, cfg.TraceObjectPath, cfg.LSMDeny,
		append([]string{}, cfg.ProtectedProcessNames...), append([]string{}, cfg.ProtectedExePaths...),
		cfg.ProtectedReplaceDefaults, cfg.ServerURL, cfg.HostKey, cfg.AgentAPIKey, cfg.AgentName, cfg.GeoIPDBPath,
		cfg.GRPCServer, cfg.GRPCServerName, cfg.GRPCClientCert, cfg.GRPCClientKey, cfg.GRPCCACert,
		cfg.LocalAPITokenFile, cfg.LocalAPITokenGroup,
	}
}

type commandInput struct {
	Args []string          `json:"args"`
	Env  map[string]string `json:"env"`
}

type commandExpected struct {
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	// Settings is what the run goes on with; null when the command ends before that.
	Settings *commandSettings `json:"settings"`
}

func runCommand(t *testing.T, mode string, in commandInput) commandExpected {
	t.Helper()
	result := filepath.Join(t.TempDir(), "settings.json")
	cmd := exec.Command(os.Args[0], in.Args...)
	cmd.Env = []string{commandEnv + "=" + mode, resultEnv + "=" + result}
	if _, own := in.Env[stopEnv]; !own {
		cmd.Env = append(cmd.Env, stopEnv+"="+stopValue)
	}
	for k, v := range in.Env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	out := commandExpected{Exit: cmd.ProcessState.ExitCode(), Stdout: stdout.String(), Stderr: stderr.String()}
	data, err := os.ReadFile(result)
	if err != nil {
		t.Fatal(err)
	}
	var written commandResult
	if err := json.Unmarshal(data, &written); err != nil {
		t.Fatal(err)
	}
	before, _, stopped := strings.Cut(out.Stderr, "Error: "+stopEnv+": address \""+stopValue+"\"")
	if stopped {
		out.Exit, out.Stderr, out.Settings = 0, before, &written.Settings
		return out
	}
	for name, usage := range written.Usage {
		out.Stderr = strings.ReplaceAll(out.Stderr, usage, "<usage of "+name+">\n")
	}
	return out
}

func TestGoldenCommandLine(t *testing.T) {
	type env = map[string]string
	args := func(s ...string) []string { return append([]string{}, s...) }
	all := env{
		"WAFIO_HOST_KEY": "env-host-key", "WAFIO_AGENT_API_KEY": "env-api-key", "WAFIO_SERVER_URL": "https://env.example",
		"WAFIO_AGENT_NAME": "env-name", "WAFIO_GRPC_SERVER": "env.example:9090", "WAFIO_GRPC_SERVER_NAME": "env.example",
		"WAFIO_GRPC_CLIENT_CERT": "/env/client.crt", "WAFIO_GRPC_CLIENT_KEY": "/env/client.key",
		"WAFIO_GRPC_CA_CERT": "/env/ca.crt", "WAFIO_LOCAL_API_TOKEN_FILE": "/env/token",
		"WAFIO_LOCAL_API_TOKEN_GROUP": "env-group", "WAFIO_EBPF_MAP_SCALE": "0.25", "WAFIO_LSM_DENY": "true",
		"WAFIO_PROTECTED_PROCESSES": "env-a, env-b", "WAFIO_PROTECTED_EXE_PATHS": "/env/x,/env/y",
		"WAFIO_PROTECTED_REPLACE_DEFAULTS": "true",
	}
	envFlags := []string{
		"host-key", "agent-api-key", "server-url", "agent-name", "grpc-server", "grpc-server-name", "grpc-client-cert",
		"grpc-client-key", "grpc-ca-cert", "local-api-token-file", "local-api-token-group",
	}
	flagged, emptied := []string{}, []string{}
	for _, name := range envFlags {
		flagged = append(flagged, "--"+name, "flag-"+name)
		emptied = append(emptied, "--"+name, "")
	}
	flagged = append(flagged, "--ebpf-map-scale=0.5", "--lsm-deny=false", "--protected-processes=flag-a",
		"--protected-exe-paths", "/flag/x", "--protected-replace-defaults=false")

	type c struct {
		name string
		args []string
		env  env
	}
	inputs := []c{
		{"nothing given", args(), env{}},
		{"every variable", args(), all},
		{"every flag wins over its variable", flagged, all},
		{"an empty text flag falls back to the variable", emptied, all},
		{"empty flags of checked settings hide the variable",
			args("--ebpf-map-scale=", "--protected-processes=", "--protected-exe-paths", ""), all},
		{"every other flag", args("--listen", "127.0.0.1:2", "--interface", "ens3", "--xdp-obj", "/o/x.o", "--tc-obj=/o/t.o",
			"--pin-path", "/sys/fs/bpf/other", "--xdp-mode", "skb", "--trace", "--trace-obj", "/o/tr.o", "--geoip-db", "/db/c.mmdb"), env{}},
		{"the unit with nothing set", args("--interface", "eth0", "--ebpf=true", "--xdp-obj", "", "--tc-obj", "",
			"--geoip-db", "", "--trace=true", "--trace-obj", ""), env{}},
		{"the unit of an installer", args("--interface=ens3", "--geoip-db=/etc/wafio/security-data/geoip/country.mmdb",
			"--xdp-obj=/opt/wafio/ebpf/wafio_xdp.o", "--ebpf", "--trace"), env{}},
		{"the listener off", args("--listen="), env{}},
		{"a value that starts like a flag", args("--agent-name", "--trace"), env{}},
		{"the last of a repeated flag", args("--interface", "a", "--interface=b", "--trace", "--trace=false"), env{}},
		{"list flags repeat and take commas", args("--protected-processes", "nginx, haproxy", "--protected-processes=envoy",
			"--protected-exe-paths=/opt/a,/opt/b"), env{}},
		{"a quoted list item", args(`--protected-exe-paths="/opt/a,b",/opt/c`), env{}},
		{"a bare quote in a list", args(`--protected-processes=a"b`), env{}},
		{"an empty list item", args("--protected-processes=a,,b"), env{}},
		{"a refused name from the variable", args(), env{"WAFIO_PROTECTED_PROCESSES": "/usr/bin/x"}},
		{"replace defaults with nothing", args("--protected-replace-defaults"), env{}},
		{"replace defaults variable not a boolean", args(), env{"WAFIO_PROTECTED_REPLACE_DEFAULTS": "yes"}},
		{"retired flags", args("--lsm=false", "--lsm-block-connect", "--trace"), env{}},
		{"retired flag not a boolean", args("--lsm=maybe"), env{}},
		{"unknown flag", args("--nope"), env{}},
		{"unknown flag with a value", args("--trace", "--nope=1"), env{}},
		{"unknown short flag", args("-x"), env{}},
		{"a flag without its value", args("--interface"), env{}},
		{"a boolean does not take the next argument", args("--trace", "false"), env{}},
		{"unknown command", args("zzz"), env{}},
		{"arguments after two dashes", args("--trace", "--", "zzz"), env{}},
		{"neither part enabled", args("--ebpf=false"), env{}},
		{"trace alone", args("--ebpf=false", "--trace"), env{}},
		{"protected settings are checked first", args("--ebpf=false"),
			env{"WAFIO_PROTECTED_PROCESSES": "..", "WAFIO_EBPF_MAP_SCALE": "2", "WAFIO_LSM_DENY": "x"}},
		{"then the map scale", args("--ebpf=false"), env{"WAFIO_EBPF_MAP_SCALE": "2", "WAFIO_LSM_DENY": "x"}},
		{"then the LSM setting", args("--ebpf=false"), env{"WAFIO_LSM_DENY": "x"}},
		{"map scale flag auto over the variable", args("--ebpf-map-scale", "auto"), env{"WAFIO_EBPF_MAP_SCALE": "0.25"}},
		{"xdp mode is kept as written", args("--xdp-mode", "HW"), env{}},
		{"metrics address off the loopback", args(), env{stopEnv: "0.0.0.0:9100"}},
		{"metrics address by name", args(), env{stopEnv: "localhost:9100"}},
		{"metrics address without a port", args(), env{stopEnv: "127.0.0.1"}},
		{"metrics address IPv6 without brackets", args(), env{stopEnv: "::1:9100"}},
		{"help", args("--help"), env{}},
		{"help short", args("-h"), env{}},
		{"help command", args("help"), env{}},
		{"help wins over a refused setting", args("--help", "--ebpf=false"), env{}},
		{"fetch-data help", args("fetch-data", "--help"), env{}},
		{"help fetch-data", args("help", "fetch-data"), env{}},
		{"fetch-data takes no flag of the agent", args("--trace", "fetch-data"), env{}},
		{"fetch-data unknown flag", args("fetch-data", "--nope"), env{}},
		{"fetch-data WAF profile", args("fetch-data", "--profile", "agent"), env{}},
		{"fetch-data profile is trimmed", args("fetch-data", "--profile= all "), env{}},
		{"fetch-data WAF component", args("fetch-data", "--only", "crs"), env{}},
		{"fetch-data one WAF component of two", args("fetch-data", "--only", "geoip-country, Malware"), env{}},
		{"lsm alone", args("lsm"), env{}},
		{"lsm help", args("lsm", "--help"), env{}},
		{"lsm with an unknown word", args("lsm", "zzz"), env{}},
		{"lsm enable help", args("lsm", "enable", "--help"), env{}},
		{"lsm disable help", args("lsm", "disable", "-h"), env{}},
		{"lsm status help", args("help", "lsm", "status"), env{}},
		{"lsm enable takes no argument", args("lsm", "enable", "now"), env{}},
		{"lsm unknown flag", args("lsm", "status", "--nope"), env{}},
		{"help before a command", args("--help", "fetch-data"), env{}},
		{"help short before a command", args("-h", "lsm", "status"), env{}},
		{"a command name as a flag value", args("--agent-name", "fetch-data"), env{}},
		{"a command name after an unknown flag", args("--nope", "fetch-data"), env{}},
		{"a command after a boolean", args("--trace", "lsm", "status"), env{}},
		{"the lsm flag before the subcommand", args("lsm", "--env-file", "/x", "status", "--help"), env{}},
		{"the lsm flag without its value", args("lsm", "enable", "--env-file"), env{}},
		{"fetch-data ignores arguments", args("fetch-data", "extra", "--profile", "agent"), env{}},
		{"help of no command", args("help", "zzz"), env{}},
		{"help of no lsm command", args("help", "lsm", "zzz"), env{}},
		{"help short not a boolean", args("-h=maybe"), env{}},
		{"help short off", args("-h=false", "--trace"), env{}},
		{"help short with a letter", args("-hx"), env{}},
		{"a lone dash", args("-"), env{}},
		{"a bad flag", args("--=x"), env{}},
		{"three dashes", args("---trace"), env{}},
		{"text after a quoted list item", args(`--protected-processes="a"b`), env{}},
		{"an unterminated quote", args(`--protected-processes="a`), env{}},
		{"a list item with a quote after a quoted one", args(`--protected-processes="a""b",c`), env{}},
		{"only the first line of a list", args("--protected-processes", "a,b\nc"), env{}},
		{"a bad value before an unknown flag", args("--trace=x", "--nope"), env{}},
		{"a retired flag before an unknown flag", args("--lsm", "--nope"), env{}},
	}
	for _, value := range []string{"1", "t", "T", "TRUE", "true", "True", "0", "f", "F", "FALSE", "false", "False", "yes", "on", ""} {
		inputs = append(inputs, c{"boolean flag " + value, args("--trace=" + value), env{}})
	}
	for _, value := range []string{"1", " True ", "0", "F", "", "  ", "maybe"} {
		inputs = append(inputs,
			c{"LSM deny variable " + value, args(), env{"WAFIO_LSM_DENY": value}},
			c{"replace defaults variable " + value, args(),
				env{"WAFIO_PROTECTED_PROCESSES": "a", "WAFIO_PROTECTED_REPLACE_DEFAULTS": value}})
	}
	for _, value := range []string{"auto", "AUTO", " 0.5 ", "1", "1.", ".5", "0", "1.5", "-1", "1e-1", "+0.5", "half", "  "} {
		inputs = append(inputs,
			c{"map scale variable " + value, args(), env{"WAFIO_EBPF_MAP_SCALE": value}},
			c{"map scale flag " + value, args("--ebpf-map-scale=" + value), env{}})
	}

	cases := make([]golden.Case, 0, len(inputs))
	for _, in := range inputs {
		input := commandInput{in.args, in.env}
		now, next := runCommand(t, "now", input), runCommand(t, "next", input)
		one := golden.Case{Name: in.name, Input: input, Expected: now}
		a, _ := json.Marshal(now)
		if b, _ := json.Marshal(next); string(a) != string(b) {
			one.Differs = &golden.Difference{
				Reason:   "objects under /etc/wafio/ebpf, the jail token group and https flags, no HTTP push, no completion command",
				Expected: next,
			}
		}
		cases = append(cases, one)
	}
	golden.Check(t, "host-agent", "command_line", cases)
}
