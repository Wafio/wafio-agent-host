package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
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
	b.Run = func(name string, args ...string) error {
		runs = append(runs, strings.Join(append([]string{name}, args...), " "))
		return nil
	}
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
	if !strings.Contains(out.String(), "Reboot") || !strings.Contains(out.String(), "turn it on there") {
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
	if len(*runs) != 3 {
		t.Errorf("runs = %v, want update-grub, the restart and update-grub", *runs)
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

// disable stops a running agent from denying at once: it restarts it after the env file
// and before update-grub, which can fail, and goes on without systemd.
func TestLSMBootDisableRestartsTheAgent(t *testing.T) {
	const grub, restart = "/usr/sbin/update-grub", "/usr/sbin/systemctl try-restart wafio-host-agent.service"
	for name, tc := range map[string]struct {
		missing, failing string
		runs             []string
		out, err         string
	}{
		"restart first":     {runs: []string{restart, grub}, out: "Kills pause"},
		"without systemd":   {missing: "systemctl", runs: []string{grub}, out: "restart the agent yourself"},
		"update-grub fails": {failing: grub, runs: []string{restart, grub}, out: "Kills pause", err: "update-grub failed"},
		"restart fails":     {failing: "/usr/sbin/systemctl", runs: []string{restart, grub}, out: "Removed", err: "restart it yourself"},
	} {
		b, runs := newLSMBootLab(t, "lockdown,yama")
		if err := b.Enable(&bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		*runs = nil
		lookPath, run := b.LookPath, b.Run
		b.LookPath = func(n string) (string, error) {
			if n == tc.missing {
				return "", errors.New("not found")
			}
			return lookPath(n)
		}
		b.Run = func(n string, args ...string) error {
			if v, _ := envValue(b.EnvFile, EnvLSMDeny); v != "0" {
				t.Errorf("%s: %s ran with %s=%q", name, n, EnvLSMDeny, v)
			}
			_ = run(n, args...)
			if n == tc.failing {
				return errors.New("exit status 1")
			}
			return nil
		}
		var out bytes.Buffer
		err := b.Disable(&out)
		if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: error %v, want %q", name, err, tc.err)
		}
		if !slices.Equal(*runs, tc.runs) || !strings.Contains(out.String(), tc.out) {
			t.Errorf("%s: runs %q, output %s", name, *runs, out.String())
		}
	}
}

// Who decides Kill blocking: the dashboard's choice over the host's own setting, except
// that a host set to off takes no "on".
func TestLoadLSMDeny(t *testing.T) {
	on, off := true, false
	for _, tc := range []struct {
		env, flag                     string // flag: --lsm-deny as given, "" when not
		unchosen, chosenOn, chosenOff bool
	}{
		{env: "", unchosen: false, chosenOn: true, chosenOff: false},
		{env: "1", unchosen: true, chosenOn: true, chosenOff: false},
		{env: "0", unchosen: false, chosenOn: false, chosenOff: false},
		{env: "true", unchosen: true, chosenOn: true, chosenOff: false},
		{env: "0", flag: "true", unchosen: true, chosenOn: true, chosenOff: false},
		{env: "1", flag: "false", unchosen: false, chosenOn: false, chosenOff: false},
	} {
		c := HostConfig{LSMDeny: tc.flag == "true"}
		if err := c.LoadLSMDeny(func(string) string { return tc.env }, tc.flag != ""); err != nil {
			t.Fatal(err)
		}
		m := hostTraceConfig(c, wafebpf.MapSizes{})
		got := []bool{m.KillBlockingWanted(nil), m.KillBlockingWanted(&on), m.KillBlockingWanted(&off)}
		if want := []bool{tc.unchosen, tc.chosenOn, tc.chosenOff}; !slices.Equal(got, want) {
			t.Errorf("env %q flag %q: unchosen, on, off = %v, want %v", tc.env, tc.flag, got, want)
		}
	}
	var c HostConfig
	if err := c.LoadLSMDeny(func(string) string { return "maybe" }, false); err == nil {
		t.Error("invalid boolean accepted")
	}
}
