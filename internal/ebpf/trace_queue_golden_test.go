package ebpf

import (
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

// classEvent holds the fields of an event that its queue class depends on.
type classEvent struct {
	EventType     uint32 `json:"event_type"`
	EventName     string `json:"event_name"`
	Category      string `json:"category"`
	Severity      uint32 `json:"severity"`
	Filename      string `json:"filename"`
	Flags         uint32 `json:"flags"`
	Action        uint32 `json:"action"`
	OutcomeUpdate bool   `json:"outcome_update"`
}

type classInput struct {
	Policies []EnforcementPolicy `json:"policies"`
	Event    classEvent          `json:"event"`
}

type classExpected struct {
	Class  string `json:"class"`
	Urgent bool   `json:"urgent"`
}

var className = map[TraceClass]string{
	TraceClassSignificant: "significant", TraceClassWatched: "watched", TraceClassNoise: "noise",
}

func runClass(t *testing.T, name string, in classInput) golden.Case {
	t.Helper()
	pe := NewPolicyEngine()
	if err := pe.ReplacePolicies(in.Policies); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	names := traceKeepBuiltin
	pe.SetKillCandidateRouting(func(r killRoutes) { names = r.KeepNames })
	e := in.Event
	evt := TraceEvent{EventType: e.EventType, EventName: e.EventName, Category: e.Category, Severity: e.Severity,
		Filename: e.Filename, Flags: e.Flags, Action: e.Action, OutcomeUpdate: e.OutcomeUpdate}
	want := classExpected{className[classifyTraceEvent(&evt, names)], traceEventUrgent(&evt)}
	return golden.Case{Name: name, Input: in, Expected: want}
}

func open(path string, flags uint32) classEvent {
	return classEvent{EventType: TraceOpen, EventName: "openat", Category: "file", Filename: path, Flags: flags}
}

func TestGoldenQueueClass(t *testing.T) {
	with := func(e classEvent, f func(*classEvent)) classEvent {
		f(&e)
		return e
	}
	read := open("/var/log/app.log", 0)
	connect := classEvent{EventType: TraceConnect, EventName: "connect", Category: "network"}
	policy := []EnforcementPolicy{enabled(1, "alert", EnforcementPolicy{MatchFilename: "/srv/app/secrets.yml,/srv/keys/"})}
	inputs := []struct {
		name     string
		policies []EnforcementPolicy
		event    classEvent
	}{
		{"plain read", nil, read},
		{"plain connect", nil, connect},
		{"medium severity", nil, with(read, func(e *classEvent) { e.Severity = SevMedium })},
		{"high severity is urgent", nil, with(read, func(e *classEvent) { e.Severity = SevHigh })},
		{"low severity", nil, with(read, func(e *classEvent) { e.Severity = SevLow })},
		{"alerted", nil, with(read, func(e *classEvent) { e.Action = ActionAlert })},
		{"outcome update", nil, with(connect, func(e *classEvent) { e.OutcomeUpdate = true })},
		{"process category", nil, classEvent{EventType: TraceExecve, EventName: "execve", Category: "process"}},
		{"category holding security", nil, with(connect, func(e *classEvent) { e.Category = "network,security" })},
		{"read of a credential file", nil, open("/etc/shadow", 0)},
		{"name in upper case", nil, open("/etc/SHADOW", 0)},
		{"name as a middle component of a read", nil, open("/srv/shadow/x", 0)},
		{"directory name keeps a read", nil, open("/etc/cron.d/x", 0)},
		{"read of the account list", nil, open("/etc/passwd", 0)},
		{"write of the account list", nil, open("/etc/passwd", 1)},
		{"truncating open", nil, open("/etc/hosts", 0o1000)},
		{"write of an unlisted file", nil, open("/var/log/app.log", 1)},
		{"relative write", nil, open("notes.txt", 2)},
		{"relative read", nil, open("notes.txt", 0)},
		{"open without a path", nil, open("", 1)},
		{"unlink of a listed name", nil, with(open("/etc/shadow", 0), func(e *classEvent) {
			e.EventType, e.EventName = TraceUnlink, "unlink"
		})},
		{"policy file name", policy, open("/srv/app/secrets.yml", 0)},
		{"policy directory", policy, open("/srv/keys/a/b", 0)},
		{"the same file without the policy", nil, open("/srv/app/secrets.yml", 0)},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		policies := c.policies
		if policies == nil {
			policies = []EnforcementPolicy{}
		}
		cases = append(cases, runClass(t, c.name, classInput{policies, c.event}))
	}
	golden.Check(t, "enforce", "queue_class", cases)
}

type nameHash struct {
	Hash uint64 `json:"hash"`
}

func TestGoldenKeepNames(t *testing.T) {
	cases := []golden.Case{{Name: "built-in names", Input: []EnforcementPolicy{},
		Expected: keepEntries(shedKeepNames(nil), map[string]uint8{})}}
	for _, name := range []string{"shadow", "SHADOW", "Shadow.Bak", "", "émile", "Émile"} {
		cases = append(cases, golden.Case{Name: "hash of " + name, Input: name, Expected: nameHash{traceNameHash(name)}})
	}
	golden.Check(t, "enforce", "keep_names", cases)
}
