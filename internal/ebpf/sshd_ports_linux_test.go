package ebpf

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// sshProc is one process of a fake /proc: an SSH daemon unless named.
type sshProc struct {
	name   string // comm and executable; "systemd" is PID 1
	uid    int
	listen []string // local_address of its listeners, hex
}

func fakeSSHProc(t *testing.T, procs ...sshProc) string {
	t.Helper()
	root := t.TempDir()
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	table, inode := "header\n", 1000
	for i, p := range procs {
		pid, name := 100+i, cmp.Or(p.name, "sshd")
		if name == "systemd" {
			pid = 1
		}
		dir := filepath.Join(root, fmt.Sprint(pid))
		write(filepath.Join(dir, "comm"), name+"\n")
		link("/usr/sbin/"+name, filepath.Join(dir, "exe"))
		for fd, addr := range p.listen {
			inode++
			link(fmt.Sprintf("socket:[%d]", inode), filepath.Join(dir, "fd", fmt.Sprint(3+fd)))
			table += fmt.Sprintf("   0: %s 00000000:0000 0A 00000000:00000000 00:00000000 00000000 %d 0 %d 1\n", addr, p.uid, inode)
		}
	}
	write(filepath.Join(root, "net", "tcp"), table)
	return root
}

// any4 and loop4 spell a listener on every address and on 127.0.0.1.
func any4(port int) string  { return fmt.Sprintf("00000000:%04X", port) }
func loop4(port int) string { return fmt.Sprintf("0100007F:%04X", port) }

// The ports of the listeners, and which single allowed port then passes the
// lockout check.
func TestReadSSHDPorts(t *testing.T) {
	flood := sshProc{uid: 1001}
	for port := 1100; port < 1110; port++ {
		flood.listen = append(flood.listen, any4(port))
	}
	user := sshProc{uid: 1000, listen: []string{any4(2222)}}
	root := sshProc{uid: 0, listen: []string{any4(22)}}
	for name, tc := range map[string]struct {
		procs   []sshProc
		unit    string // a drop-in of ssh.socket
		ports   []uint16
		accepts []uint16
	}{
		"root only":                  {procs: []sshProc{root}, ports: []uint16{22}, accepts: []uint16{22}},
		"other user only":            {procs: []sshProc{user}, ports: []uint16{2222}, accepts: []uint16{2222}},
		"both":                       {procs: []sshProc{root, user}, ports: []uint16{22}, accepts: []uint16{22}},
		"socket activated on 22":     {procs: []sshProc{{name: "systemd", listen: []string{any4(22), any4(111)}}, user}, ports: []uint16{22}, accepts: []uint16{22}},
		"socket activated elsewhere": {procs: []sshProc{{name: "systemd", listen: []string{any4(2200), any4(111)}}, user}, unit: "[Socket]\nListenStream=\nListenStream = [::]:2200\nListenStream=/run/ssh.sock\n", ports: []uint16{22, 2200}, accepts: []uint16{22, 2200}},
		"socket a root daemon holds": {procs: []sshProc{{name: "systemd", listen: []string{any4(2200)}}, {uid: 0, listen: []string{any4(2200)}}}, unit: "[Socket]\nListenStream=2200\n", ports: []uint16{2200}, accepts: []uint16{2200}},
		"nothing found":              {accepts: []uint16{22}},
		"22 held by another service": {procs: []sshProc{{name: "docker-proxy", listen: []string{any4(22)}}, user}, ports: []uint16{2222}, accepts: []uint16{2222}},
		"session forward":            {procs: []sshProc{user, {uid: 1000, listen: []string{loop4(6010)}}}, ports: []uint16{2222}, accepts: []uint16{2222}},
		"other user on loopback":     {procs: []sshProc{{uid: 1000, listen: []string{loop4(2222)}}}, ports: []uint16{2222}, accepts: []uint16{2222}},
		"many ports":                 {procs: []sshProc{flood, {uid: 1000, listen: []string{any4(2222)}}}, ports: []uint16{1100, 1101, 1102, 1103, 1104, 1105, 1106, 1107, 1108, 1109, 2222}, accepts: []uint16{2222}},
		"many ports beside root":     {procs: []sshProc{flood, root}, ports: []uint16{22}, accepts: []uint16{22}},
	} {
		proc := fakeSSHProc(t, tc.procs...)
		if tc.unit != "" {
			dropIn := filepath.Join(proc, "1", "root", "etc", "systemd", "system", "ssh.socket.d")
			if err := os.MkdirAll(dropIn, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dropIn, "listen.conf"), []byte(tc.unit), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		found := readSSHDPorts(proc)
		ports := found.guard
		if !slices.Equal(ports, tc.ports) {
			t.Errorf("%s: ports=%v, want %v", name, ports, tc.ports)
		}
		for _, allowed := range []uint16{22, 2200, 2222} {
			_, err := ValidateHostFirewall(FirewallSafetyInput{
				Config:           guardConfig(),
				PortPolicyConfig: &PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"},
				PortPolicies:     []PortPolicyAPI{{Port: allowed, Proto: "tcp", Direction: "ingress", Action: "allow"}},
				SSHPorts:         ports,
			}, true)
			passes := slices.Contains(tc.accepts, allowed)
			if passes && err != nil || !passes && !errors.Is(err, ErrIngressDenyNeedsAllow) {
				t.Errorf("%s: only %d allowed: %v, passes want %t", name, allowed, err, passes)
			}
		}
	}
}

// A state that passes by the 22 beside a systemd socket alone is warned about,
// and so is one that closes 22 while only another user's daemon listens; one that
// closes the port of that daemon is refused.
func TestAssumedPortWarns(t *testing.T) {
	t.Cleanup(func() {
		sshdPortsCache.mu.Lock()
		defer sshdPortsCache.mu.Unlock()
		sshdPortsCache.found, sshdPortsCache.at = detectedSSHPorts{}, time.Time{}
	})
	socket := detectedSSHPorts{guard: []uint16{22, 2222}, socketOnly: true}
	user := detectedSSHPorts{guard: []uint16{2222}, userOnly: true}
	for name, tc := range map[string]struct {
		found          detectedSSHPorts
		allowed        []uint16
		warns, refused bool
	}{
		"socket, 22":        {found: socket, allowed: []uint16{22}, warns: true},
		"socket, its port":  {found: socket, allowed: []uint16{2222}},
		"user daemon, 22":   {found: user, allowed: []uint16{22}, refused: true},
		"user daemon, its":  {found: user, allowed: []uint16{2222}, warns: true},
		"user daemon, both": {found: user, allowed: []uint16{22, 2222}},
		"user daemon on 22": {found: detectedSSHPorts{guard: []uint16{22}, userOnly: true}, allowed: []uint16{22}},
		"root daemon":       {found: detectedSSHPorts{guard: []uint16{2222}}, allowed: []uint16{2222}},
	} {
		sshdPortsCache.mu.Lock()
		sshdPortsCache.found, sshdPortsCache.at = tc.found, time.Now()
		sshdPortsCache.mu.Unlock()
		var rules []PortPolicyAPI
		for _, port := range tc.allowed {
			rules = append(rules, PortPolicyAPI{Port: port, Proto: "tcp", Direction: "ingress", Action: "allow"})
		}
		warnings, err := ValidateHostFirewall(FirewallSafetyInput{
			Config:           guardConfig(),
			PortPolicyConfig: &PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"},
			PortPolicies:     rules,
			SSHPorts:         DetectSSHDPorts(),
		}, true)
		if (err != nil) != tc.refused {
			t.Errorf("%s: err=%v, want refused=%t", name, err, tc.refused)
		}
		if got := slices.ContainsFunc(warnings, func(w FirewallWarning) bool { return w.Code == "SSH_PORT_ASSUMED" }); got != tc.warns {
			t.Errorf("%s: warns=%t, want %t", name, got, tc.warns)
		}
	}
}
