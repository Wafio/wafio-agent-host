package ebpf

import (
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

// matchEvent holds the fields of an event that policy matching reads.
type matchEvent struct {
	EventName string `json:"event_name"`
	Severity  uint32 `json:"severity"`
	Comm      string `json:"comm"`
	Filename  string `json:"filename"`
	UID       uint32 `json:"uid"`
	Port      uint16 `json:"port"`
	Addr      string `json:"addr"`
	Action    uint32 `json:"action"`
	PolicyID  uint32 `json:"policy_id"`
}

func (m matchEvent) event() TraceEvent {
	return TraceEvent{EventName: m.EventName, Severity: m.Severity, Comm: m.Comm, Filename: m.Filename, UID: m.UID,
		Port: m.Port, Addr: m.Addr, Action: m.Action, ActionName: actionName(m.Action), PolicyID: m.PolicyID, PID: 4242}
}

type matchInput struct {
	Policies []EnforcementPolicy `json:"policies"`
	Event    matchEvent          `json:"event"`
}

type verdictExpected struct {
	Action     uint32 `json:"action"`
	ActionName string `json:"action_name"`
	PolicyID   uint32 `json:"policy_id"`
}

type matchExpected struct {
	Evaluate verdictExpected `json:"evaluate"`
	OnEvent  verdictExpected `json:"on_event"` // the event after the userspace policies ran
	Effect   string          `json:"effect"`   // "kill", "simulate" or ""
}

type matchCase struct {
	name     string
	policies []EnforcementPolicy
	event    matchEvent
}

// enabled is a loadable policy: a kill that narrows nothing is acknowledged.
func enabled(id uint32, action string, p EnforcementPolicy) EnforcementPolicy {
	p.ID, p.Action, p.Enabled, p.KillAcknowledged = id, action, true, action == "kill"
	if p.Name == "" {
		p.Name = "policy"
	}
	return p
}

func (c matchCase) run(t *testing.T) golden.Case {
	t.Helper()
	pe := NewPolicyEngine()
	if err := pe.ReplacePolicies(c.policies); err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	var want matchExpected
	action, id := pe.Evaluate(c.event.event())
	want.Evaluate = verdictExpected{action, actionName(action), id}
	evt := c.event.event()
	applyUserspacePolicy(&evt, &evt, recordMarks{}, pe, userspaceActionEffects{
		kill: func(*TraceEvent, uint32) { want.Effect = "kill" },
		logf: func(*TraceEvent, uint32, string, ...any) { want.Effect = "simulate" },
	})
	want.OnEvent = verdictExpected{evt.Action, evt.ActionName, evt.PolicyID}
	return golden.Case{Name: c.name, Input: matchInput{c.policies, c.event}, Expected: want}
}

func TestGoldenPolicyMatch(t *testing.T) {
	all := append(commCases(), criteriaCases()...)
	all = append(all, rankCases()...)
	cases := make([]golden.Case, 0, len(all))
	for _, c := range all {
		cases = append(cases, c.run(t))
	}
	golden.Check(t, "enforce", "policy_match", cases)
}

// one is a case with a single alert policy.
func one(name string, p EnforcementPolicy, e matchEvent) matchCase {
	return matchCase{name, []EnforcementPolicy{enabled(1, "alert", p)}, e}
}

func commCases() []matchCase {
	comm := func(name, mode, terms, processName string) matchCase {
		return one(name, EnforcementPolicy{MatchComm: terms, MatchCommMode: mode},
			matchEvent{EventName: "openat", Comm: processName})
	}
	exec := func(name, event, terms, file string) matchCase {
		return one(name, EnforcementPolicy{MatchComm: terms, MatchCommMode: "exact"},
			matchEvent{EventName: event, Comm: "sh", Filename: file})
	}
	return []matchCase{
		comm("a policy without a mode matches substrings", "", "nc", "runc"),
		comm("word mode does not match inside a word", "word", "nc", "runc"),
		comm("word mode matches before a dot", "word", "nc", "nc.openbsd"),
		comm("word mode matches before a digit", "word", "python", "python3"),
		comm("word mode finds a later occurrence", "word", "nc", "ncat-nc"),
		comm("exact mode wants the whole name", "exact", "bash", "rbash"),
		comm("exact mode ignores case", "exact", "Bash", "BASH"),
		comm("exact term longer than comm", "exact", "systemd-journald", "systemd-journal"),
		comm("list with spaces and empty terms", "exact", " NC , ,socat ", "socat"),
		comm("list of empty terms matches nothing", "substring", " , ", "bash"),
		exec("exec matches the program name", "execve", "dig", "/usr/bin/dig"),
		exec("execveat matches the program name", "execveat", "dig", "/usr/bin/dig"),
		exec("open does not match the file name", "openat", "dig", "/usr/bin/dig"),
		exec("exec without a file name", "execve", "dig", ""),
	}
}

func criteriaCases() []matchCase {
	ofType := EnforcementPolicy{EventTypes: []string{"ExecVE", "openat"}}
	high := EnforcementPolicy{MinSeverity: "high"}
	paths := EnforcementPolicy{MatchFilename: " /tmp/ , /DEV/SHM/, "}
	ports := EnforcementPolicy{MatchDestPort: "4444, 1337"}
	dest := EnforcementPolicy{MatchDestIP: " 203.0.113.9 "}
	every := EnforcementPolicy{EventTypes: []string{"connect"}, MinSeverity: "low", MatchComm: "curl",
		MatchUID: uidPtr(33), MatchDestPort: "443", MatchDestIP: "203.0.113.9"}
	full := matchEvent{EventName: "connect", Severity: SevLow, Comm: "curl", UID: 33, Port: 443, Addr: "203.0.113.9"}
	otherUser := full
	otherUser.UID = 34
	peer := func(event, addr string) matchEvent { return matchEvent{EventName: event, Addr: addr, Port: 80} }
	return []matchCase{
		one("event type ignores case", ofType, matchEvent{EventName: "execve"}),
		one("event type not listed", ofType, matchEvent{EventName: "unlink"}),
		one("severity at the threshold", high, matchEvent{EventName: "openat", Severity: SevHigh}),
		one("severity below the threshold", high, matchEvent{EventName: "openat", Severity: SevMedium}),
		one("path term ignores case", paths, matchEvent{EventName: "openat", Filename: "/dev/shm/x"}),
		one("path term anywhere in the path", paths, matchEvent{EventName: "openat", Filename: "/var/TMP/x"}),
		one("path not listed", paths, matchEvent{EventName: "openat", Filename: "/etc/tmp"}),
		one("uid zero", EnforcementPolicy{MatchUID: uidPtr(0)}, matchEvent{EventName: "setuid"}),
		one("uid differs", EnforcementPolicy{MatchUID: uidPtr(0)}, matchEvent{EventName: "setuid", UID: 1000}),
		one("port in the list", ports, matchEvent{EventName: "bind", Port: 1337}),
		one("port not in the list", ports, matchEvent{EventName: "connect", Port: 80}),
		one("destination of a connect", dest, peer("connect", "203.0.113.9")),
		one("destination of a mapped address", dest, peer("sendto", "::ffff:203.0.113.9")),
		one("bind has no destination", dest, peer("bind", "203.0.113.9")),
		one("another destination", dest, peer("connect", "203.0.113.10")),
		one("IPv6 destination", dest, peer("connect", "2001:db8::9")),
		one("destination unknown", dest, peer("connect", "")),
		one("every criterion holds", every, full),
		one("one criterion fails", every, otherUser),
	}
}

func rankCases() []matchCase {
	exec := matchEvent{EventName: "execve", Comm: "nc"}
	decided := func(action, id uint32) matchEvent {
		e := exec
		e.Action, e.PolicyID = action, id
		return e
	}
	p := func(id uint32, action string) EnforcementPolicy { return enabled(id, action, EnforcementPolicy{}) }
	disabled := p(1, "kill")
	disabled.Enabled = false
	return []matchCase{
		{"no policies", nil, exec},
		{"disabled policy", []EnforcementPolicy{disabled}, exec},
		{"monitor policy decides nothing", []EnforcementPolicy{p(1, "monitor")}, exec},
		{"kill outranks alert", []EnforcementPolicy{p(1, "alert"), p(2, "kill")}, exec},
		{"alert outranks simulate", []EnforcementPolicy{p(1, "simulate"), p(2, "alert")}, exec},
		{"equal rank takes the lowest id", []EnforcementPolicy{p(9, "alert"), p(3, "alert"), p(5, "alert")}, exec},
		{"block acts as alert", []EnforcementPolicy{p(1, "block")}, exec},
		{"simulate only logs", []EnforcementPolicy{p(4, "simulate")}, exec},
		{"dry-run is simulate", []EnforcementPolicy{p(4, "dry-run")}, exec},
		{"userspace kill outranks a kernel alert", []EnforcementPolicy{p(2, "kill")}, decided(ActionAlert, 7)},
		{"userspace alert keeps a kernel alert", []EnforcementPolicy{p(2, "alert")}, decided(ActionAlert, 7)},
		{"the kernel's own policy is not counted again", []EnforcementPolicy{p(7, "kill")}, decided(ActionAlert, 7)},
		{"already killed in the kernel", []EnforcementPolicy{p(2, "kill")}, decided(ActionKill, 7)},
	}
}
