package ebpf

import (
	"bytes"
	"maps"
	"net/netip"
	"slices"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type severityRoute struct {
	Type        uint32 `json:"type"`
	MinSeverity uint32 `json:"min_severity"`
}

type nameEntry struct {
	Name  string `json:"name"`
	Flags uint8  `json:"flags,omitempty"` // TRACE_KEEP_* bits
	Hash  uint64 `json:"hash"`
}

type slotExpected struct {
	PolicyID uint32   `json:"policy_id"`
	Flags    uint32   `json:"flags"`
	UID      uint32   `json:"uid"`
	IP       string   `json:"ip"`
	Ports    []uint16 `json:"ports"`
}

type maskEntry struct {
	Key   string `json:"key"`
	Slots uint64 `json:"slots"`
}

type lsmExpected struct {
	Enabled   bool             `json:"enabled"`
	HookMask  [lsmHooks]uint64 `json:"hook_mask"`
	NeedName  uint64           `json:"need_name"`
	NeedPath  uint64           `json:"need_path"`
	NeedExtra uint64           `json:"need_extra"`
	Slots     []slotExpected   `json:"slots"`
	Names     []maskEntry      `json:"names"`
	Paths     []maskEntry      `json:"paths"`
	Policies  []uint32         `json:"policies"`
}

type routesExpected struct {
	Types     []severityRoute `json:"types"`
	OpenNames []nameEntry     `json:"open_names"`
	// KeepNamesAdded lists the keep names whose bits differ from the built-in table (keep_names.json).
	KeepNamesAdded []nameEntry `json:"keep_names_added"`
	LSM            lsmExpected `json:"lsm"`
}

func keepEntries(names, without map[string]uint8) []nameEntry {
	out := []nameEntry{}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if without[name] != names[name] {
			out = append(out, nameEntry{name, names[name], traceNameHash(name)})
		}
	}
	return out
}

func lsmView(t lsmTables) lsmExpected {
	out := lsmExpected{Enabled: t.Enabled, HookMask: t.Ctl.HookMask, NeedName: t.Ctl.NeedName,
		NeedPath: t.Ctl.NeedPath, NeedExtra: t.Ctl.NeedExtra, Slots: []slotExpected{}, Names: []maskEntry{},
		Paths: []maskEntry{}, Policies: append([]uint32{}, t.Policies...)}
	for _, s := range t.Slots[:len(t.Policies)] {
		ports := []uint16{}
		for _, p := range s.Ports {
			if p != 0 {
				ports = append(ports, p)
			}
		}
		out.Slots = append(out.Slots, slotExpected{s.PolicyID, s.Flags, s.UID, netip.AddrFrom4(s.IP).String(), ports})
	}
	for name, mask := range t.Names {
		out.Names = append(out.Names, maskEntry{string(bytes.TrimRight(name[:], "\x00")), mask})
	}
	for path, mask := range t.Paths {
		out.Paths = append(out.Paths, maskEntry{path, mask})
	}
	byKey := func(a, b maskEntry) int { return bytes.Compare([]byte(a.Key), []byte(b.Key)) }
	slices.SortFunc(out.Names, byKey)
	slices.SortFunc(out.Paths, byKey)
	return out
}

func runRoutes(t *testing.T, name string, policies []EnforcementPolicy) golden.Case {
	t.Helper()
	pe := NewPolicyEngine()
	if err := pe.ReplacePolicies(policies); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var got killRoutes
	pe.SetKillCandidateRouting(func(r killRoutes) { got = r })
	want := routesExpected{Types: []severityRoute{}, OpenNames: []nameEntry{},
		KeepNamesAdded: keepEntries(got.KeepNames, traceKeepBuiltin), LSM: lsmView(got.LSM)}
	for _, et := range slices.Sorted(maps.Keys(got.Types)) {
		want.Types = append(want.Types, severityRoute{et, got.Types[et]})
	}
	for _, n := range slices.Sorted(maps.Keys(got.OpenNames)) {
		want.OpenNames = append(want.OpenNames, nameEntry{Name: n, Hash: traceNameHash(n)})
	}
	return golden.Case{Name: name, Input: loadInput{Policies: policies}, Expected: want}
}

func TestGoldenKillRoutes(t *testing.T) {
	cases := []golden.Case{}
	for _, c := range append(routeCases(), denyCases()...) {
		cases = append(cases, runRoutes(t, c.name, c.policies))
	}
	golden.Check(t, "enforce", "kill_routes", cases)
}

type routeCase struct {
	name     string
	policies []EnforcementPolicy
}

func kill(id uint32, p EnforcementPolicy) EnforcementPolicy { return enabled(id, "kill", p) }

func on(events ...string) []string { return events }

func routeCases() []routeCase {
	one := func(name string, p ...EnforcementPolicy) routeCase { return routeCase{name, p} }
	shadow := EnforcementPolicy{EventTypes: on("openat"), MinSeverity: "high", MatchFilename: "/etc/shadow"}
	off := kill(1, shadow)
	off.Enabled = false
	return []routeCase{
		one("no policies"),
		one("alert policy routes nothing", enabled(1, "alert", shadow)),
		one("disabled kill policy", off),
		one("kill on exec by name", kill(1, EnforcementPolicy{EventTypes: on("execve"), MatchComm: "xmrig"})),
		one("kill on any event of a user", kill(1, EnforcementPolicy{MatchUID: uidPtr(1000)})),
		one("kill on an open raised by severity", kill(1, shadow)),
		one("directory term", kill(1, EnforcementPolicy{EventTypes: on("openat"), MinSeverity: "medium",
			MatchFilename: "/etc/sudoers.d/, /Proc/"})),
		one("open at any severity needs no name", kill(1, EnforcementPolicy{EventTypes: on("openat"),
			MatchFilename: "/etc/shadow"})),
		one("lowest severity wins",
			kill(1, EnforcementPolicy{EventTypes: on("ptrace"), MinSeverity: "critical", MatchComm: "gdb"}),
			kill(2, EnforcementPolicy{EventTypes: on("PTRACE"), MinSeverity: "low", MatchComm: "strace"})),
		one("destination address routes only connect and sendto",
			kill(1, EnforcementPolicy{EventTypes: on("execve", "connect", "sendto"), MatchDestIP: "203.0.113.9"})),
		one("alert adds a keep name", enabled(1, "alert", EnforcementPolicy{MatchFilename: "/srv/app/secrets.yml"})),
		one("simulate with a broad term adds none",
			enabled(1, "simulate", EnforcementPolicy{MatchFilename: "/tmp/,lib,/usr/bin/"})),
		one("policy term widens a built-in name", kill(1, EnforcementPolicy{EventTypes: on("openat"),
			MinSeverity: "high", MatchFilename: "/etc/passwd"})),
	}
}

func denyCases() []routeCase {
	one := func(name string, p ...EnforcementPolicy) routeCase { return routeCase{name, p} }
	connect := on("connect", "sendto")
	return []routeCase{
		one("relative path term is left to the kill",
			kill(1, EnforcementPolicy{EventTypes: on("openat"), MatchFilename: "secrets.yml"})),
		one("nested prefixes share their slots",
			kill(1, EnforcementPolicy{EventTypes: on("openat"), MatchFilename: "/srv/"}),
			kill(2, EnforcementPolicy{EventTypes: on("unlink"), MatchFilename: "/srv/app/data"})),
		one("exact name longer than comm", kill(1, EnforcementPolicy{EventTypes: on("execve"),
			MatchComm: "systemd-journald", MatchCommMode: "exact"})),
		one("ports of a connect", kill(1, EnforcementPolicy{EventTypes: connect, MatchDestPort: "4444,1337"})),
		one("more ports than a slot holds",
			kill(1, EnforcementPolicy{EventTypes: connect, MatchDestPort: "1,2,3,4,5,6,7,8,9"})),
		one("severity above the hook floor", kill(1, EnforcementPolicy{EventTypes: on("execve", "finit_module"),
			MinSeverity: "critical", MatchComm: "insmod"})),
		one("path criterion on a module load",
			kill(1, EnforcementPolicy{EventTypes: on("finit_module"), MatchFilename: "/tmp/evil.ko"})),
		one("event without a hook", kill(1, EnforcementPolicy{EventTypes: on("ptrace"), MatchComm: "gdb"})),
		one("slots follow the policy ids",
			kill(9, EnforcementPolicy{EventTypes: on("bpf"), MatchUID: uidPtr(33)}),
			kill(4, EnforcementPolicy{EventTypes: on("socket"), MatchComm: "esp-tool"}),
			kill(6, EnforcementPolicy{EventTypes: on("ptrace"), MatchComm: "gdb"})),
	}
}
