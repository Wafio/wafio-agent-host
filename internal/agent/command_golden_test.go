package agent

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-agent-host/internal/golden"
)

type lsmInput struct {
	KernelList string `json:"kernel_list"`
	Grub       bool   `json:"grub"`
	// UpdateGrub: "ok", "missing" or "fails".
	UpdateGrub string  `json:"update_grub"`
	EnvFile    *string `json:"env_file"`
	EnvMode    string  `json:"env_mode"`
	// DropIn writes the GRUB drop-in before the first step.
	DropIn bool     `json:"drop_in"`
	Steps  []string `json:"steps"`
}

type lsmStep struct {
	Output string  `json:"output"`
	Error  string  `json:"error"`
	DropIn *string `json:"drop_in"`
	Env    *string `json:"env"`
	Mode   string  `json:"mode"`
	Runs   int     `json:"runs"`
}

func runLSMCase(t *testing.T, in lsmInput) []lsmStep {
	t.Helper()
	dir := t.TempDir()
	b := LSMBoot{
		LSMList: filepath.Join(dir, "lsm"), Grub: filepath.Join(dir, "default", "grub"),
		EnvFile: filepath.Join(dir, "wafio", "host-agent.env"), Unit: "wafio-host-agent.service",
	}
	write := func(path, body string, mode os.FileMode) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(b.LSMList, in.KernelList+"\n", 0o644)
	if in.Grub {
		write(b.Grub, "GRUB_DEFAULT=0\n", 0o644)
	}
	if in.DropIn {
		write(b.dropIn(), "x\n", 0o644)
	}
	if in.EnvFile != nil {
		mode, err := strconv.ParseUint(in.EnvMode, 8, 32)
		if err != nil {
			t.Fatal(err)
		}
		write(b.EnvFile, *in.EnvFile, os.FileMode(mode))
	}
	runs := 0
	b.LookPath = func(name string) (string, error) {
		if in.UpdateGrub == "missing" {
			return "", errors.New("not found")
		}
		return "/usr/sbin/" + name, nil
	}
	b.Run = func(string, ...string) error {
		runs++
		if in.UpdateGrub == "fails" {
			return errors.New("exit status 1")
		}
		return nil
	}
	portable := func(s string) string { return strings.ReplaceAll(s, dir, "$DIR") }
	file := func(path string) *string {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		s := portable(string(data))
		return &s
	}
	var steps []lsmStep
	for _, name := range in.Steps {
		var out bytes.Buffer
		act := map[string]func() error{
			"enable": func() error { return b.Enable(&out) }, "disable": func() error { return b.Disable(&out) },
			"status": func() error { return b.Status(&out) },
		}[name]
		step := lsmStep{}
		if err := act(); err != nil {
			step.Error = portable(err.Error())
		}
		step.Output, step.DropIn, step.Env, step.Runs = portable(out.String()), file(b.dropIn()), file(b.EnvFile), runs
		if st, err := os.Stat(b.EnvFile); err == nil {
			step.Mode = "0" + strconv.FormatUint(uint64(st.Mode().Perm()), 8)
		}
		steps = append(steps, step)
	}
	return steps
}

func TestGoldenLSMCommand(t *testing.T) {
	text := func(s string) *string { return &s }
	const apparmor = "lockdown,capability,landlock,yama,apparmor"
	all := []string{"status", "enable", "status", "disable", "status"}
	cases := []golden.Case{}
	for _, c := range []struct {
		name string
		in   lsmInput
	}{
		{"a kernel without BPF-LSM", lsmInput{KernelList: apparmor, Grub: true, UpdateGrub: "ok",
			EnvFile: text("WAFIO_INTERFACE=ens3\nWAFIO_LSM_DENY=0\n"), EnvMode: "0640", Steps: all}},
		{"a kernel with BPF-LSM and no env file", lsmInput{KernelList: apparmor + ",bpf", Grub: true, UpdateGrub: "ok", Steps: all}},
		{"a list with shell characters", lsmInput{KernelList: "lockdown,yama;reboot", Grub: true, UpdateGrub: "ok",
			Steps: []string{"enable", "status"}}},
		{"no GRUB configuration", lsmInput{KernelList: apparmor, UpdateGrub: "ok", Steps: []string{"enable"}}},
		{"no update-grub", lsmInput{KernelList: apparmor, Grub: true, UpdateGrub: "missing", Steps: []string{"enable"}}},
		{"update-grub fails", lsmInput{KernelList: apparmor, Grub: true, UpdateGrub: "fails", Steps: []string{"enable", "disable"}}},
		{"an env file written by hand", lsmInput{KernelList: "bpf", UpdateGrub: "ok", EnvMode: "0600",
			EnvFile: text("\n\n# keep\n export WAFIO_LSM_DENY = '1' \nA=1\nWAFIO_LSM_DENY=\"0\"\n\n\n"), Steps: all}},
		{"a comment is not a setting", lsmInput{KernelList: "bpf", UpdateGrub: "ok", EnvMode: "0600",
			EnvFile: text("#WAFIO_LSM_DENY=1"), Steps: []string{"status", "enable", "status"}}},
		{"disable with no update-grub", lsmInput{KernelList: apparmor, UpdateGrub: "missing", DropIn: true, Steps: []string{"disable"}}},
	} {
		expected := runLSMCase(t, c.in)
		one := golden.Case{Name: c.name, Input: c.in, Expected: expected}
		if c.name == "disable with no update-grub" {
			fixed := append([]lsmStep{}, expected...)
			fixed[0].Output = strings.Replace(fixed[0].Output, "and ran update-grub; the kernel drops BPF-LSM at the next reboot.",
				"but update-grub was not found; update the boot loader by hand, then the kernel drops BPF-LSM at the next reboot.", 1)
			one.Differs = &golden.Difference{Reason: "does not say update-grub ran when it was not found", Expected: fixed}
		}
		cases = append(cases, one)
	}
	golden.Check(t, "host-agent", "lsm_command", cases)
}

type derivedInput struct {
	Flag string            `json:"flag"`
	Env  map[string]string `json:"env"`
}

func TestGoldenDerivedSettings(t *testing.T) {
	log.SetFlags(0)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr); log.SetFlags(log.LstdFlags) })

	type env = map[string]string
	cases := []golden.Case{}
	add := func(name string, in derivedInput, expected any) {
		cases = append(cases, golden.Case{Name: name, Input: in, Expected: expected})
	}
	for _, in := range []derivedInput{
		{"", env{}}, {"/flag.mmdb", env{"WAFIO_GEO_COUNTRY_DB_PATH": "/a"}},
		{"", env{"WAFIO_GEO_COUNTRY_DB_PATH": " /a ", "WAFIO_GEOIP_DB_PATH": "/b"}},
		{"  ", env{"WAFIO_GEOIP_DB_PATH": "/b"}}, {"", env{"WAFIO_GEO_COUNTRY_DB_PATH": " ", "WAFIO_GEOIP_DB_PATH": "/b"}},
	} {
		add("geoip "+in.Flag+" "+strconv.Itoa(len(cases)), in, hostGeoIPPath(in.Flag, func(k string) string { return in.Env[k] }))
	}
	modes := map[wafebpf.XDPAttachMode]string{
		wafebpf.XDPModeAuto: "auto", wafebpf.XDPModeSKB: "skb", wafebpf.XDPModeDriver: "driver", wafebpf.XDPModeHW: "hw",
	}
	for _, mode := range []string{"auto", "skb", "SKB", "Driver", "hw", "HW", "", " skb", "generic", "offload"} {
		add("xdp-mode "+mode, derivedInput{Flag: mode}, modes[xdpAttachMode(mode)])
	}
	for _, path := range []string{"", "  ", " /state.json "} {
		t.Setenv(envFirewallStateFile, path)
		files := firewallStateFiles()
		add("firewall state "+path, derivedInput{Env: env{envFirewallStateFile: path}}, files)
		if strings.TrimSpace(path) == "" {
			cases[len(cases)-1].Differs = &golden.Difference{
				Reason:   "a directory of the agent's own before the one other units use",
				Expected: []string{files[0], "/run/wafio-host-agent/firewall-last-good.json", files[1]},
			}
		}
	}
	for _, in := range []derivedInput{
		{Env: env{"XDG_RUNTIME_DIR": "/run/user/0"}}, {Env: env{}},
		{Env: env{"WAFIO_CONTAINER_SOCKET": " /x.sock ", "XDG_RUNTIME_DIR": "/run/user/0"}},
		{Env: env{"WAFIO_CONTAINER_SOCKET": " ", "XDG_RUNTIME_DIR": "/r"}},
	} {
		t.Setenv("WAFIO_CONTAINER_SOCKET", in.Env["WAFIO_CONTAINER_SOCKET"])
		t.Setenv("XDG_RUNTIME_DIR", in.Env["XDG_RUNTIME_DIR"])
		got := containerSocketCandidates()
		add("container sockets "+strconv.Itoa(len(cases)), in, got)
		if in.Env["XDG_RUNTIME_DIR"] == "" {
			cases[len(cases)-1].Differs = &golden.Difference{
				Reason: "no rootless candidate without a runtime directory", Expected: got[:2]}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name string
		cfg  HostConfig
	}{
		{"gRPC without its files", HostConfig{GRPCServer: "cp:9090"}},
		{"the retired API key", HostConfig{AgentAPIKey: "k"}},
	} {
		logged.Reset()
		warnAgentAPIKey(c.cfg)
		startHostTelemetry(ctx, c.cfg, nil, nil)
		add(c.name, derivedInput{Flag: c.cfg.GRPCServer, Env: env{"WAFIO_AGENT_API_KEY": c.cfg.AgentAPIKey}},
			strings.Split(strings.TrimSpace(logged.String()), "\n"))
	}
	golden.Check(t, "host-agent", "derived_settings", cases)
}
