package agent

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// LSMBoot switches BPF-LSM denial of Kill policies on or off for this host, the
// part of it that needs root here (the dashboard switches a running agent). Two
// settings take part: the kernel's LSM list, which only the boot command line
// sets (a GRUB drop-in, then a reboot), and WAFIO_LSM_DENY in the agent's env
// file (read at agent start). The drop-in repeats the list the kernel runs and
// adds bpf, because lsm= replaces the list: AppArmor and the others stay.
type LSMBoot struct {
	LSMList  string // the kernel's active LSMs: /sys/kernel/security/lsm
	Grub     string // /etc/default/grub; its grub.d directory holds the drop-in
	EnvFile  string // the agent's env file
	Unit     string // the agent's systemd unit, for the restart hint
	LookPath func(string) (string, error)
	Run      func(name string, args ...string) error
}

// lsmListPattern: names the kernel prints, comma separated. The drop-in is
// shell code GRUB sources, so nothing else may reach it.
var lsmListPattern = regexp.MustCompile(`^[a-z0-9_]+(,[a-z0-9_]+)*$`)

func (b LSMBoot) dropIn() string {
	return filepath.Join(b.Grub+".d", "99-wafio-bpf-lsm.cfg")
}

func (b LSMBoot) kernelLSMs() ([]string, error) {
	data, err := os.ReadFile(b.LSMList)
	if err != nil {
		return nil, fmt.Errorf("read the kernel's LSM list: %w", err)
	}
	var out []string
	for _, name := range strings.Split(strings.TrimSpace(string(data)), ",") {
		if name = strings.TrimSpace(name); name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

// Enable writes the drop-in when the kernel does not run BPF-LSM yet, runs
// update-grub, and switches denial on in the env file.
func (b LSMBoot) Enable(w io.Writer) error {
	active, err := b.kernelLSMs()
	if err != nil {
		return err
	}
	kernelOn := slices.Contains(active, "bpf")
	if !kernelOn {
		list := strings.Join(append(active, "bpf"), ",")
		if !lsmListPattern.MatchString(list) {
			return fmt.Errorf("the kernel's LSM list %q has unexpected characters; add lsm=...,bpf to the kernel command line by hand", list)
		}
		if _, err := os.Stat(b.Grub); err != nil {
			return fmt.Errorf("%s not found: this host does not boot through a Debian or Ubuntu GRUB configuration; add lsm=%s to the kernel command line by hand and reboot", b.Grub, list)
		}
		updateGrub, err := b.LookPath("update-grub")
		if err != nil {
			return fmt.Errorf("update-grub not found; add lsm=%s to the kernel command line by hand and reboot", list)
		}
		body := fmt.Sprintf("# Written by wafio-host-agent lsm enable: the kernel's LSM list plus bpf, so Kill\n# policies can deny through BPF-LSM. Remove with wafio-host-agent lsm disable.\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX lsm=%s\"\n", list)
		if err := os.MkdirAll(filepath.Dir(b.dropIn()), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(b.dropIn(), []byte(body), 0o644); err != nil {
			return err
		}
		if err := b.Run(updateGrub); err != nil {
			return fmt.Errorf("update-grub failed (%w); %s is written, run update-grub again before rebooting", err, b.dropIn())
		}
		fmt.Fprintf(w, "Added lsm=%s to the kernel command line (%s) and ran update-grub.\n", list, b.dropIn())
	}
	if err := setEnvValue(b.EnvFile, EnvLSMDeny, "1"); err != nil {
		return err
	}
	fmt.Fprintf(w, "Denial is on in %s (%s=1).\n", b.EnvFile, EnvLSMDeny)
	if kernelOn {
		fmt.Fprintf(w, "The kernel already runs BPF-LSM. Restart the agent to start denying: systemctl restart %s\n", b.Unit)
	} else {
		fmt.Fprintf(w, "Reboot to start the kernel with BPF-LSM. Until then Kill policies only kill.\n")
	}
	fmt.Fprintf(w, "If blocking was turned off in the dashboard, turn it on there.\n")
	return nil
}

// Disable switches denial off in the env file, restarts the agent so that it
// stops denying without a reboot or a control plane (a hung agent when systemd
// kills it, 90 s by default), and removes the drop-in. The kernel keeps BPF-LSM
// until the next reboot, which does nothing while denial is off.
func (b LSMBoot) Disable(w io.Writer) error {
	if err := setEnvValue(b.EnvFile, EnvLSMDeny, "0"); err != nil {
		return err
	}
	fmt.Fprintf(w, "Denial is off in %s (%s=0).\n", b.EnvFile, EnvLSMDeny)
	// The restart first: update-grub can take long or fail.
	return errors.Join(b.restartAgent(w), b.removeDropIn(w))
}

func (b LSMBoot) restartAgent(w io.Writer) error {
	systemctl, err := b.LookPath("systemctl")
	if err != nil {
		fmt.Fprintf(w, "systemctl was not found: restart the agent yourself to stop denying now.\n")
		return nil
	}
	fmt.Fprintf(w, "Restarting %s, if it runs, to stop denying now. Kills pause for the seconds this takes.\n", b.Unit)
	if err := b.Run(systemctl, "try-restart", b.Unit); err != nil {
		return fmt.Errorf("systemctl try-restart %s failed (%w): the agent may still deny, restart it yourself", b.Unit, err)
	}
	return nil
}

func (b LSMBoot) removeDropIn(w io.Writer) error {
	switch err := os.Remove(b.dropIn()); {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	updateGrub, err := b.LookPath("update-grub")
	if err != nil {
		fmt.Fprintf(w, "Removed %s. update-grub was not found, so the boot configuration still asks for BPF-LSM: run update-grub (as root, /usr/sbin/update-grub) before the next reboot.\n", b.dropIn())
		return nil
	}
	if err := b.Run(updateGrub); err != nil {
		return fmt.Errorf("removed %s, but update-grub failed: %w", b.dropIn(), err)
	}
	fmt.Fprintf(w, "Removed %s and ran update-grub; the kernel drops BPF-LSM at the next reboot.\n", b.dropIn())
	return nil
}

// Status prints the three settings.
func (b LSMBoot) Status(w io.Writer) error {
	active, err := b.kernelLSMs()
	if err != nil {
		fmt.Fprintf(w, "Kernel LSMs: unknown (%v)\n", err)
	} else {
		state := "not running BPF-LSM"
		if slices.Contains(active, "bpf") {
			state = "running BPF-LSM"
		}
		fmt.Fprintf(w, "Kernel LSMs: %s (%s)\n", strings.Join(active, ","), state)
	}
	if _, err := os.Stat(b.dropIn()); err == nil {
		fmt.Fprintf(w, "GRUB drop-in: %s\n", b.dropIn())
	} else {
		fmt.Fprintf(w, "GRUB drop-in: none\n")
	}
	v, err := envValue(b.EnvFile, EnvLSMDeny)
	switch {
	case err != nil:
		fmt.Fprintf(w, "%s: unknown (%v)\n", EnvLSMDeny, err)
	case v == "":
		fmt.Fprintf(w, "%s: not set in %s (off unless turned on in the dashboard)\n", EnvLSMDeny, b.EnvFile)
	default:
		fmt.Fprintf(w, "%s=%s in %s\n", EnvLSMDeny, v, b.EnvFile)
	}
	return nil
}

// envValue returns key's value in an env file, "" when the file or key is absent.
func envValue(path, key string) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	v := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, val, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(sc.Text()), "export "), "="); ok && strings.TrimSpace(k) == key {
			v = strings.Trim(strings.TrimSpace(val), `"'`)
		}
	}
	return v, sc.Err()
}

// setEnvValue sets key=value in an env file: it replaces every line that sets
// key, or appends one, and keeps the rest and the file mode. A missing file is
// created readable by root only.
func setEnvValue(path, key, value string) error {
	mode := fs.FileMode(0o600)
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		if st, err := os.Stat(path); err == nil {
			mode = st.Mode().Perm()
		}
	}
	var lines []string
	set := false
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if k, _, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "export "), "="); ok && strings.TrimSpace(k) == key {
			if set {
				continue
			}
			line, set = key+"="+value, true
		}
		if line != "" || len(lines) > 0 {
			lines = append(lines, line)
		}
	}
	if !set {
		lines = append(lines, key+"="+value)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")+"\n"), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
