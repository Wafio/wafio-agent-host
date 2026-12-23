package ebpf

import (
	"slices"
	"strings"
	"testing"
)

func TestParseListenPorts(t *testing.T) {
	const tcp = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0000000000000000 100 0 0 10 0
   1: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2222 1 0000000000000000 100 0 0 10 0
   2: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3333 1 0000000000000000 100 0 0 10 0
   3: 0A00000A:0016 0B00000A:D431 01 00000000:00000000 02:00000000 00000000     0        0 1111 1 0000000000000000 20 4 30 10 -1
   4: garbage
`
	want := []listener{{inode: 1111, port: 22}, {inode: 2222, port: 2222, uid: 1000}, {inode: 3333, port: 8080, loopback: true}}
	if got := parseListeners(strings.NewReader(tcp)); !slices.Equal(got, want) {
		t.Fatalf("listeners %v", got)
	}
	for addr, loopback := range map[string]bool{
		"00000000": false, "0100007F": true, "0200007F": true, "7F000001": false,
		"00000000000000000000000000000000": false, "00000000000000000000000001000000": true,
		"0000000000000000FFFF00000100007F": true, "0000000000000000FFFF00000A00000A": false,
	} {
		if loopbackHex(addr) != loopback {
			t.Errorf("loopbackHex(%q) = %t", addr, !loopback)
		}
	}
	if got := sortedUniquePorts([]uint16{22, 2222, 22}); !slices.Equal(got, []uint16{22, 2222}) {
		t.Fatalf("dedupe %v", got)
	}
	if sortedUniquePorts(nil) != nil {
		t.Fatal("empty input must stay nil (guard falls back to 22)")
	}
	for link, want := range map[string]uint64{"socket:[4242]": 4242, "pipe:[1]": 0, "socket:[x]": 0, "socket:[12": 0} {
		got, ok := socketInode(link)
		if got != want || ok != (want != 0) {
			t.Fatalf("%q -> %d %v", link, got, ok)
		}
	}
}

func TestIsSSHDaemon(t *testing.T) {
	for _, tc := range []struct {
		comm, exe string
		want      bool
	}{
		{"sshd", "/usr/sbin/sshd", true},
		{"sshd", "/usr/sbin/sshd (deleted)", true},
		{"dropbear", "/usr/sbin/dropbear", true},
		{"sshd", "/tmp/evil", false},      // comm is settable by any process
		{"evil", "/usr/sbin/sshd", false}, // both must agree
		{"sshd-session", "/usr/lib/openssh/sshd-session", false},
	} {
		if got := isSSHDaemon(tc.comm, tc.exe); got != tc.want {
			t.Fatalf("%q %q -> %v", tc.comm, tc.exe, got)
		}
	}
}

// A change is refused only when it takes SSH access away: root's sshd on 22, a
// user's on 2222, and a policy in force that opens 2222 only.
func TestGuardJudgesAChangeAgainstThePolicyInForce(t *testing.T) {
	conntrack := &FullConfigAPI{Global: GlobalConfigAPI{Enabled: true, EnableConntrack: true}}
	denyAll := &PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"}
	allowAll := &PortPolicyConfigAPI{DefaultIngress: "allow", DefaultEgress: "allow"}
	allow := func(ports ...uint16) (rules []PortPolicyAPI) {
		for _, p := range ports {
			rules = append(rules, PortPolicyAPI{Port: p, Proto: "tcp", Direction: "ingress", Action: "allow"})
		}
		return rules
	}
	env := HostFirewallEnv{Exemptions: true, SSHPorts: []uint16{22}, NamedSSHPorts: []uint16{22, 2222}}
	inForce := func(policy *PortPolicyConfigAPI, ports ...uint16) fakeFirewallState {
		return fakeFirewallState{cfg: conntrack, policy: policy, rules: allow(ports...), env: env}
	}
	for _, tc := range []struct {
		name   string
		state  fakeFirewallState
		pushed []uint16
		accept bool
		report []uint16
	}{
		{"22 was not open: 2222 alone stays", inForce(denyAll, 2222), []uint16{2222, 80}, true, []uint16{22, 2222}},
		{"22 was not open: 2222 is taken away", inForce(denyAll, 2222), []uint16{80}, false, []uint16{22, 2222}},
		{"no SSH port was open", inForce(denyAll, 80), []uint16{80, 443}, true, []uint16{22}},
		{"no SSH port was open, nothing allowed", inForce(denyAll, 80), nil, false, []uint16{22}},
		{"22 is taken away", inForce(denyAll, 22, 2222), []uint16{2222}, false, []uint16{22}},
		{"no policy in force", inForce(allowAll), []uint16{2222}, false, []uint16{22}},
	} {
		in := FirewallSafetyInput{Config: conntrack, PortPolicyConfig: denyAll, PortPolicies: allow(tc.pushed...), SSHPorts: env.SSHPorts}
		_, refusal := ValidateHostFirewall(in, true)
		if refusal == nil {
			t.Fatalf("%s: the strict check passes", tc.name)
		}
		warnings, err := judgeRefusedSSH(tc.state, in, true, refusal)
		if (err == nil) != tc.accept {
			t.Errorf("%s: %v, want accept = %v", tc.name, err, tc.accept)
		}
		if tc.accept && (len(warnings) != 1 || !strings.Contains(warnings[0].Message, "22/tcp")) {
			t.Errorf("%s: warnings %v, want one that names 22/tcp", tc.name, warnings)
		}
		// The local API judges a write the same way.
		ch := localFirewallChange{upserts: allow(tc.pushed...)}
		if tc.accept {
			if _, err := validateLocalFirewallChange(tc.state, ch); err != nil {
				t.Errorf("%s: local write refused: %v", tc.name, err)
			}
		}
		if got := reportedSSHPorts(tc.state); !slices.Equal(got, tc.report) {
			t.Errorf("%s: reported %v, want %v", tc.name, got, tc.report)
		}
	}
	// A policy in force that drops nothing decides nothing.
	observed := inForce(denyAll, 2222)
	observed.cfg = &FullConfigAPI{Global: GlobalConfigAPI{Enabled: true, MonitorOnly: true, EnableConntrack: true}}
	if got := reportedSSHPorts(observed); !slices.Equal(got, []uint16{22}) {
		t.Errorf("monitor only: reported %v", got)
	}
}

// detectedFirewallState takes the SSH ports from the listeners, as Manager does.
type detectedFirewallState struct{ fakeFirewallState }

func (detectedFirewallState) HostFirewallEnv() HostFirewallEnv {
	return HostFirewallEnv{Exemptions: true, SSHPorts: DetectSSHDPorts(), NamedSSHPorts: NamedSSHPorts()}
}

// A change is judged on where SSH listens now, not on the cached ports. A block
// of one address asks nothing of the port and does not look again.
func TestChangeIsJudgedOnTheListenersOfNow(t *testing.T) {
	was := lookUpSSHPorts
	defer func() { lookUpSSHPorts = was; ForgetSSHPorts() }()
	listen := func(port uint16) {
		lookUpSSHPorts = func() detectedSSHPorts { return detectedSSHPorts{guard: []uint16{port}, named: []uint16{port}} }
	}
	listen(22)
	ForgetSSHPorts()
	DetectSSHDPorts()
	listen(2222)
	rule := func(port uint16) PortPolicyAPI {
		return PortPolicyAPI{Port: port, Proto: "tcp", Direction: "ingress", Action: "allow"}
	}
	state := detectedFirewallState{fakeFirewallState{
		cfg:    &FullConfigAPI{Global: GlobalConfigAPI{Enabled: true, EnableConntrack: true}},
		policy: &PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"},
		rules:  []PortPolicyAPI{rule(22), rule(2222)},
	}}
	if _, err := validateLocalFirewallChange(state, localFirewallChange{blockAdd: []IPEntry{{IP: "198.51.100.9"}}}); err != nil {
		t.Fatal(err)
	}
	if got := DetectSSHDPorts(); !slices.Equal(got, []uint16{22}) {
		t.Errorf("a block of one address looked again: %v", got)
	}
	closing := rule(2222)
	if _, err := validateLocalFirewallChange(state, localFirewallChange{remove: &closing}); err == nil {
		t.Error("the rule of the port sshd moved to was removed")
	}
}
