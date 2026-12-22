package ebpf

import (
	"strings"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type protectConfig struct {
	Names           []string `json:"names"`
	ExePaths        []string `json:"exe_paths"`
	ReplaceDefaults bool     `json:"replace_defaults"`
}

func (c protectConfig) config() ProtectedProcessConfig {
	return ProtectedProcessConfig{Names: c.Names, ExePaths: c.ExePaths, ReplaceDefaults: c.ReplaceDefaults}
}

func configured(names, exePaths []string, replace bool) protectConfig {
	return protectConfig{append([]string{}, names...), append([]string{}, exePaths...), replace}
}

type identity struct {
	Exe       string `json:"exe"` // /proc/<pid>/exe link text, "" when unreadable
	Comm      string `json:"comm"`
	HostExe   string `json:"host_exe"` // "yes", "no" or "unknown"
	HostMntNS string `json:"host_mnt_ns"`
	RootUIDs  string `json:"root_uids"`
	Preload   bool   `json:"preload"`
	Kthread   string `json:"kthread"`
	Cgroup    string `json:"cgroup"`
}

var triValue = map[string]tri{"yes": triYes, "no": triNo, "unknown": triUnknown}

func (i identity) proc() procIdentity {
	return procIdentity{exe: i.Exe, comm: i.Comm, hostExe: triValue[i.HostExe], hostMntNS: triValue[i.HostMntNS],
		rootUIDs: triValue[i.RootUIDs], preload: i.Preload, kthread: triValue[i.Kthread], cgroup: i.Cgroup}
}

// verified is a root process whose image is the host file, in the host mount namespace.
func verified(exe, comm string, changes ...func(*identity)) identity {
	i := identity{Exe: exe, Comm: comm, HostExe: "yes", HostMntNS: "yes", RootUIDs: "yes", Kthread: "unknown"}
	for _, f := range changes {
		f(&i)
	}
	return i
}

// threadOnly is a process without a readable exe link.
func threadOnly(comm, kthread, hostMntNS string) identity {
	return identity{Comm: comm, HostExe: "unknown", HostMntNS: hostMntNS, RootUIDs: "unknown", Kthread: kthread}
}

func notRoot(i *identity)           { i.RootUIDs = "no" }
func otherImage(i *identity)        { i.HostExe = "no" }
func otherMntNS(i *identity)        { i.HostMntNS = "no" }
func preloaded(i *identity)         { i.Preload = true }
func unit(c string) func(*identity) { return func(i *identity) { i.Cgroup = c } }

type identityInput struct {
	Config   protectConfig `json:"config"`
	Identity identity      `json:"identity"`
}

type identityExpected struct {
	Candidate bool   `json:"candidate"` // the exe link alone names a protected binary
	Protected bool   `json:"protected"`
	Reason    string `json:"reason"`
}

type identityCase struct {
	name     string
	config   protectConfig
	identity identity
}

func TestGoldenProtectedIdentity(t *testing.T) {
	all := append(imageCases(), threadCases()...)
	all = append(all, unitCases()...)
	cases := make([]golden.Case, 0, len(all))
	for _, c := range all {
		s := NewProtectedProcessSetFromConfig(c.config.config())
		ok, reason := s.matchIdentity(c.identity.proc())
		cases = append(cases, golden.Case{Name: c.name, Input: identityInput{c.config, c.identity},
			Expected: identityExpected{c.identity.Exe != "" && s.isCandidate(c.identity.Exe), ok, reason}})
	}
	golden.Check(t, "protect", "identity", cases)
}

var withExtras = configured([]string{"my-daemon"}, []string{"/opt/acme/bin/agentd"}, false)

func imageCases() []identityCase {
	const sshd, agentd = "/usr/sbin/sshd", "/opt/acme/bin/agentd"
	c := func(name string, id identity) identityCase { return identityCase{name, withExtras, id} }
	return []identityCase{
		c("sshd", verified(sshd, "sshd")),
		c("name longer than comm", verified("/usr/lib/systemd/systemd-journald", "systemd-journal")),
		c("configured name", verified("/usr/bin/my-daemon", "my-daemon")),
		c("configured path", verified(agentd, "agentd")),
		c("configured path runs as any user", verified(agentd, "agentd", notRoot)),
		c("built-in name needs root", verified(sshd, "sshd", notRoot)),
		c("uid unknown", verified(sshd, "sshd", func(i *identity) { i.RootUIDs = "unknown" })),
		c("loader injection", verified(sshd, "sshd", preloaded)),
		c("image is not the host file", verified(sshd, "sshd", otherImage, otherMntNS)),
		c("image unverified", verified(sshd, "sshd", func(i *identity) { i.HostExe = "unknown" })),
		c("replaced image in the host namespace", verified(sshd+" (deleted)", "sshd")),
		c("replaced image in another namespace", verified(sshd+" (deleted)", "sshd", otherMntNS)),
		c("replaced image that is not the host's", verified(sshd+" (deleted)", "sshd", otherImage)),
		c("path with dot segments", verified("/usr/sbin/../sbin/./sshd", "sshd")),
		c("protected name outside a system directory", verified("/tmp/sshd", "sshd")),
		c("comm is ignored when exe is known", verified("/usr/bin/python3", "sshd")),
		{"built-ins replaced", configured([]string{"my-daemon"}, nil, true), verified(sshd, "sshd")},
	}
}

func threadCases() []identityCase {
	c := func(name string, id identity) identityCase { return identityCase{name, withExtras, id} }
	return []identityCase{
		c("kernel thread by comm", threadOnly("sshd", "yes", "yes")),
		c("kernel thread by truncated comm", threadOnly("systemd-journal", "yes", "yes")),
		c("comm with NUL padding", threadOnly("sshd\x00\x00", "yes", "yes")),
		c("renamed zombie leader", threadOnly("sshd", "unknown", "unknown")),
		c("comm of a user process", threadOnly("dockerd", "no", "yes")),
		c("kernel thread with unknown namespace", threadOnly("sshd", "yes", "unknown")),
		c("kernel thread with another comm", threadOnly("kworker/0:1", "yes", "yes")),
		c("nothing readable", threadOnly("", "unknown", "unknown")),
	}
}

func unitCases() []identityCase {
	const waf, wafUnit = "/usr/local/bin/wafio-waf-agent", "/system.slice/wafio-waf-agent.service"
	const session = "/user.slice/user-1000.slice/session-3.scope"
	const networkd, netUnit = "/lib/systemd/systemd-networkd", "/system.slice/systemd-networkd.service"
	agent := func(name, exe string, changes ...func(*identity)) identityCase {
		id := verified(exe, "wafio-waf-agent", append([]func(*identity){notRoot, otherMntNS}, changes...)...)
		return identityCase{name, withExtras, id}
	}
	replaced := configured(nil, []string{waf}, true)
	return []identityCase{
		agent("WAF agent in its unit", waf, unit(wafUnit)),
		agent("bundle WAF agent in its unit", "/opt/wafio/wafio-waf-agent", unit(wafUnit)),
		agent("replaced WAF agent in its unit needs no namespace", waf+" (deleted)", unit(wafUnit)),
		agent("WAF agent in a session scope", waf, unit(session)),
		agent("WAF agent in a sub-cgroup", waf, unit(wafUnit+"/sub")),
		agent("WAF agent with no cgroup", waf),
		agent("WAF agent copy in tmp", "/tmp/wafio-waf-agent", unit(wafUnit)),
		{"networkd in its unit", withExtras, verified(networkd, "systemd-network", notRoot, unit(netUnit))},
		{"networkd outside its unit", withExtras, verified(networkd, "systemd-network", notRoot, unit(session))},
		{"a listed built-in path keeps its unit", replaced, verified(waf, "wafio-waf-agent", unit(session))},
		{"a listed built-in path in its unit", replaced, verified(waf, "wafio-waf-agent", notRoot, unit(wafUnit))},
	}
}

type setExpected struct {
	Error            string   `json:"error"` // every refused entry, one per line
	DefaultsReplaced bool     `json:"defaults_replaced"`
	Names            []string `json:"names"`
	ExePaths         []string `json:"exe_paths"`
	Risky            []string `json:"risky"`
	RiskyWarning     string   `json:"risky_warning"`
	Summary          string   `json:"summary"`
}

func TestGoldenProtectedSets(t *testing.T) {
	list := func(s ...string) []string { return s }
	inputs := []struct {
		name string
		in   protectConfig
	}{
		{"built-ins only", configured(nil, nil, false)},
		{"extras are added", withExtras},
		{"spaces and duplicates", configured(list(" b ", "a", "b", "sshd"), list("/opt/x ", "/opt/x"), false)},
		{"names replace the built-ins", configured(list("my-daemon"), nil, true)},
		{"paths replace the built-ins", configured(nil, list("/opt/acme/bin/agentd"), true)},
		{"replace with nothing", configured(nil, nil, true)},
		{"replace with only refused entries", configured(list("a/b"), list("relative"), true)},
		{"refused names", configured(list("", ".", "..", "/usr/bin/x", `a\b`, "a\tb", strings.Repeat("n", 256), "ok"), nil, false)},
		{"refused paths", configured(nil,
			list("", "relative/x", "/", "/opt/dir/", "/opt/../x", "/opt//x", "/opt/./x", "/a\nb"), false)},
		{"shells and interpreters", configured(
			list("bash", "Python3.12", "perl5.36", "php8.2", "lua5.4", "ruby", "nc", "pythonic", "php-fpm"),
			list("/opt/box/busybox", "/opt/app/worker"), false)},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		cfg := c.in.config()
		var want setExpected
		if err := cfg.Validate(); err != nil {
			want.Error = err.Error()
		}
		s := NewProtectedProcessSetFromConfig(cfg)
		want.DefaultsReplaced = s.defaultsReplaced
		want.Names, want.ExePaths = s.Names(), s.ExePaths()
		want.Risky, want.RiskyWarning = append([]string{}, s.RiskyEntries()...), s.RiskyWarning()
		want.Summary = s.Summary()
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: want})
	}
	golden.Check(t, "protect", "sets", cases)
}
