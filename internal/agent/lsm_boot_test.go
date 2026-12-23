package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newLSMBootLab(t *testing.T, kernelList string) (LSMBoot, *[]string) {
	t.Helper()
	dir := t.TempDir()
	b := LSMBoot{
		LSMList: filepath.Join(dir, "lsm"),
		Grub:    filepath.Join(dir, "default", "grub"),
		EnvFile: filepath.Join(dir, "wafio", "host-agent.env"),
		Unit:    "wafio-host-agent.service",
	}
	if err := os.WriteFile(b.LSMList, []byte(kernelList+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(b.Grub), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.Grub, []byte("GRUB_DEFAULT=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var runs []string
	b.LookPath = func(name string) (string, error) { return "/usr/sbin/" + name, nil }
	b.Run = func(name string, _ ...string) error { runs = append(runs, name); return nil }
	return b, &runs
}

func TestLSMBootEnableAddsBPFToTheKernelList(t *testing.T) {
	b, runs := newLSMBootLab(t, "lockdown,capability,landlock,yama,apparmor")
	if err := os.MkdirAll(filepath.Dir(b.EnvFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.EnvFile, []byte("WAFIO_INTERFACE=ens3\nWAFIO_LSM_DENY=0\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := b.Enable(&out); err != nil {
		t.Fatal(err)
	}
	dropIn, err := os.ReadFile(b.dropIn())
	if err != nil {
		t.Fatal(err)
	}
	// AppArmor and the others stay: lsm= replaces the whole list.
	if !strings.Contains(string(dropIn), `GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lsm=lockdown,capability,landlock,yama,apparmor,bpf"`) {
		t.Errorf("drop-in:\n%s", dropIn)
	}
	if len(*runs) != 1 || (*runs)[0] != "/usr/sbin/update-grub" {
		t.Errorf("runs = %v", *runs)
	}
	env, _ := os.ReadFile(b.EnvFile)
	if string(env) != "WAFIO_INTERFACE=ens3\nWAFIO_LSM_DENY=1\n" {
		t.Errorf("env file:\n%s", env)
	}
	if st, _ := os.Stat(b.EnvFile); st.Mode().Perm() != 0o640 {
		t.Errorf("env file mode %v, want 0640 kept", st.Mode().Perm())
	}
	if !strings.Contains(out.String(), "Reboot") {
		t.Errorf("output: %s", out.String())
	}

	out.Reset()
	if err := b.Disable(&out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.dropIn()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("drop-in left after disable: %v", err)
	}
	if env, _ := os.ReadFile(b.EnvFile); string(env) != "WAFIO_INTERFACE=ens3\nWAFIO_LSM_DENY=0\n" {
		t.Errorf("env file after disable:\n%s", env)
	}
	if len(*runs) != 2 {
		t.Errorf("update-grub runs = %v, want 2", *runs)
	}
}

// A kernel that runs BPF-LSM already (Debian 12 and 13) needs no GRUB change.
func TestLSMBootEnableOnAKernelWithBPF(t *testing.T) {
	b, runs := newLSMBootLab(t, "lockdown,capability,yama,apparmor,bpf")
	var out bytes.Buffer
	if err := b.Enable(&out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.dropIn()); !errors.Is(err, os.ErrNotExist) || len(*runs) != 0 {
		t.Errorf("drop-in written (%v) or update-grub run (%v)", err, *runs)
	}
	if v, _ := envValue(b.EnvFile, EnvLSMDeny); v != "1" {
		t.Errorf("%s = %q in a new env file", EnvLSMDeny, v)
	}
	if st, _ := os.Stat(b.EnvFile); st.Mode().Perm() != 0o600 {
		t.Errorf("new env file mode %v", st.Mode().Perm())
	}
	if !strings.Contains(out.String(), "systemctl restart wafio-host-agent.service") {
		t.Errorf("output: %s", out.String())
	}
}

// Without update-grub, disable says that the boot configuration is unchanged.
func TestLSMBootDisableWithoutUpdateGrub(t *testing.T) {
	b, runs := newLSMBootLab(t, "lockdown,yama")
	if err := b.Enable(&bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	var out bytes.Buffer
	if err := b.Disable(&out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "ran update-grub") || !strings.Contains(out.String(), "run update-grub") || len(*runs) != 1 {
		t.Errorf("update-grub runs %v, output: %s", *runs, out.String())
	}
}

func TestLSMBootEnableRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		list  string
		setup func(*LSMBoot)
		want  string
	}{
		"list with shell characters": {"lockdown,yama;reboot", nil, "unexpected characters"},
		"no GRUB config":             {"lockdown,yama", func(b *LSMBoot) { _ = os.Remove(b.Grub) }, "by hand"},
		"no update-grub": {"lockdown,yama", func(b *LSMBoot) {
			b.LookPath = func(string) (string, error) { return "", errors.New("not found") }
		}, "update-grub not found"},
	} {
		b, runs := newLSMBootLab(t, tc.list)
		if tc.setup != nil {
			tc.setup(&b)
		}
		if err := b.Enable(&bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(b.dropIn()); !errors.Is(err, os.ErrNotExist) || len(*runs) != 0 {
			t.Errorf("%s: a refused enable wrote or ran something", name)
		}
		if v, _ := envValue(b.EnvFile, EnvLSMDeny); v != "" {
			t.Errorf("%s: a refused enable set %s=%s", name, EnvLSMDeny, v)
		}
	}
}

func TestLoadLSMDeny(t *testing.T) {
	env := func(v string) func(string) string { return func(string) string { return v } }
	var c HostConfig
	if err := c.LoadLSMDeny(env("true"), false); err != nil || !c.LSMDeny {
		t.Errorf("env true: %v %t", err, c.LSMDeny)
	}
	c = HostConfig{}
	if err := c.LoadLSMDeny(env("true"), true); err != nil || c.LSMDeny {
		t.Errorf("flag given wins: %v %t", err, c.LSMDeny)
	}
	if err := c.LoadLSMDeny(env("maybe"), false); err == nil {
		t.Error("invalid boolean accepted")
	}
}
