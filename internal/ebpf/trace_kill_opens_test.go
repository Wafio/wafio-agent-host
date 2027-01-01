package ebpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

type killOpenCase struct {
	comm  string
	uid   uint32
	path  string // as the process wrote it; a relative one is opened from /etc
	flags uint32
}

// view is the case as matchPolicy gets it.
func (c killOpenCase) view() TraceEvent {
	name := c.path
	if !filepath.IsAbs(name) {
		name = "/etc/" + name
	}
	name = filepath.Clean(name)
	sev := sensitiveOpenSeverity(name, c.flags)
	if !filepath.IsAbs(c.path) {
		sev = max(sev, relativeSensitiveSeverity(c.path, c.flags))
	}
	return TraceEvent{EventName: "openat", Comm: c.comm, UID: c.uid, Filename: name, Severity: sev, Flags: c.flags}
}

// trace_open_kill_match, compiled from wafio_trace.c, over the tables the agent
// writes: it passes every open a policy matches and rules out the ones none can.
func TestTraceOpenKillMatch(t *testing.T) {
	kill := func(p EnforcementPolicy) *EnforcementPolicy {
		p.Enabled, p.Action = true, "kill"
		return &p
	}
	uid33 := uint32(33)
	many := map[string]*EnforcementPolicy{}
	for i := range traceKillSlots + 1 {
		many[fmt.Sprint(i)] = kill(EnforcementPolicy{MatchComm: fmt.Sprintf("tool%d", i)})
	}
	sets := map[string]map[string]*EnforcementPolicy{
		"comm": {"a": kill(EnforcementPolicy{EventTypes: []string{"openat"}, MatchComm: "cat", MatchCommMode: CommMatchWord, MinSeverity: "high"})},
		"path": {"a": kill(EnforcementPolicy{EventTypes: []string{"openat"}, MatchFilename: "/etc/hosts, /etc/shadow"})},
		"uid":  {"a": kill(EnforcementPolicy{MatchUID: &uid33})},
		"two": {
			"a": kill(EnforcementPolicy{EventTypes: []string{"openat"}, MinSeverity: "critical"}),
			"b": kill(EnforcementPolicy{EventTypes: []string{"openat"}, MatchComm: "nc", MatchCommMode: CommMatchWord}),
		},
		"full": {"a": kill(EnforcementPolicy{MatchComm: "nc", MatchFilename: "/etc/shadow", EnforcementCoverage: "full"})},
		"long": {
			"a": kill(EnforcementPolicy{MatchFilename: "/var/lib/postgresql/data/pg_hba.conf, /home/deploy/.ssh/authorized_keys"}),
			"b": kill(EnforcementPolicy{MatchFilename: "/etc/kubernetes/admin.conf, /root/.aws/credentials"}),
			"c": kill(EnforcementPolicy{MatchComm: "very-long-process-name", MatchCommMode: CommMatchExact}),
		},
		"nonascii": {"a": kill(EnforcementPolicy{MatchFilename: "/srv/données"})},
		"lower": { // U+212A is a k to the agent, not to a byte by byte comparison
			"a": kill(EnforcementPolicy{MatchFilename: "/etc/kube"}),
			"b": kill(EnforcementPolicy{MatchComm: "kill", MatchCommMode: CommMatchExact}),
		},
		"port":  {"a": kill(EnforcementPolicy{MatchDestPort: "4444"})},
		"many":  many,
		"none":  {},
		"unset": {}, // no entry in the map
	}
	cases := map[string]killOpenCase{
		"shadow by pg_dump":  {comm: "pg_dump", path: "/etc/shadow"},
		"shadow by cat":      {comm: "cat", path: "/etc/shadow"},
		"hosts by cat":       {comm: "cat", path: "/etc/hosts"},
		"relative shadow":    {comm: "cat", path: "shadow"},
		"passwd":             {comm: "pg_dump", path: "/etc/passwd"},
		"upper case":         {comm: "pg_dump", path: "/etc/HOSTS"},
		"dot":                {comm: "pg_dump", path: "/etc/./hosts"},
		"two slashes":        {comm: "pg_dump", path: "/etc//shadow"},
		"dot dot":            {comm: "pg_dump", path: "/tmp/../etc/hosts"},
		"trailing slash":     {comm: "pg_dump", path: "/etc/hosts/"},
		"uid 33":             {comm: "pg_dump", uid: 33, path: "/etc/motd"},
		"write":              {comm: "pg_dump", path: "/etc/passwd", flags: 1},
		"upper comm":         {comm: "Nc", path: "/tmp/x"},
		"inside a word":      {comm: "catalog", path: "/etc/shadow"},
		"pg_hba":             {comm: "bash", path: "/var/lib/postgresql/data/pg_hba.conf"},
		"cut comm":           {comm: "very-long-proce", path: "/tmp/x"},
		"non-ASCII path":     {comm: "pg_dump", path: "/srv/données"},
		"tool16 by the 17th": {comm: "tool16", path: "/etc/motd"},
		"cat of uid 1000":    {comm: "cat", uid: 1000, path: "/etc/shadow"},
		"Kelvin in a name":   {comm: "\u212aill", path: "/tmp/x"},
		"Kelvin in a path":   {comm: "bash", path: "/etc/\u212aube/admin.conf"},
	}
	want := map[string]map[string]bool{
		"comm":     {"shadow by pg_dump": false, "shadow by cat": true, "hosts by cat": false, "relative shadow": true, "cat of uid 1000": true},
		"path":     {"passwd": false, "shadow by pg_dump": true, "upper case": true, "dot": true, "two slashes": true, "dot dot": true, "trailing slash": true},
		"uid":      {"shadow by pg_dump": false, "uid 33": true},
		"two":      {"passwd": false, "shadow by pg_dump": false, "upper comm": true},
		"full":     {"upper comm": true, "shadow by pg_dump": false},
		"long":     {"pg_hba": true, "passwd": false, "cut comm": true},
		"nonascii": {"passwd": true, "non-ASCII path": true},
		"lower":    {"Kelvin in a name": true, "Kelvin in a path": true, "shadow by pg_dump": false},
		"port":     {"shadow by pg_dump": false},
		"many":     {"tool16 by the 17th": true},
		"none":     {"shadow by cat": false},
		"unset":    {"shadow by cat": true},
	}

	var tables, calls strings.Builder
	var order [][2]string
	for set, policies := range sets {
		byID := map[uint32]*EnforcementPolicy{}
		for _, p := range policies {
			byID[uint32(len(byID)+1)] = p
		}
		var raw bytes.Buffer
		if err := binary.Write(&raw, binary.LittleEndian, compileKillOpens(byID)); err != nil {
			t.Fatal(err)
		}
		arg := "NULL"
		if set != "unset" {
			arg = "set_" + set
			fmt.Fprintf(&tables, "static const unsigned char %s[] = {%s};\n", arg, strings.Trim(strings.ReplaceAll(fmt.Sprint(raw.Bytes()), " ", ","), "[]"))
		}
		for name, c := range cases {
			fmt.Fprintf(&calls, "  run(%s, %q, %d, %q, %d);\n", arg, c.comm, c.uid, c.path, c.flags)
			order = append(order, [2]string{set, name})
		}
	}
	out := runNativeC(t, "trace_kill_opens", `typedef uint8_t __u8; typedef uint32_t __u32; typedef uint64_t __u64;
`+bpfSourceDefines(t, "wafio_trace.h", "TRACE_FILENAME_LEN", "TRACE_EVT_", "TRACE_KILL_", "SEV_")+
		bpfSourceStruct(t, "wafio_trace.h", "trace_kill_slot")+bpfSourceStruct(t, "wafio_trace.h", "trace_kill_opens")+
		fmt.Sprintf("_Static_assert(sizeof(struct trace_kill_opens) == %d, \"layout\");\n", binary.Size(killOpens{}))+`
struct wafio_event { __u32 severity, uid, flags, proc_flags; char comm[16]; char filename[TRACE_FILENAME_LEN]; };
struct trace_held { struct wafio_event evt; };
static int trace_scratch, trace_kill_opens;
static struct trace_held held;
static struct trace_kill_opens opens, *written;
static void *bpf_map_lookup_elem(void *map, const void *key) {
  (void)key;
  return map == &trace_scratch ? (void *)&held : (void *)written;
}
`+bpfSourceHelper(t, "wafio_trace.c", "trace_path_odd")+
		bpfSourceHelper(t, "wafio_trace.c", "trace_open_severity")+
		bpfSourceHelper(t, "wafio_trace.c", "trace_open_kill_match")+"\n"+tables.String()+`
static void run(const unsigned char *set, const char *comm, __u32 uid, const char *path, __u32 flags) {
  written = NULL;
  if (set) { memcpy(&opens, set, sizeof opens); written = &opens; }
  memset(&held, 0, sizeof held);
  strncpy(held.evt.comm, comm, sizeof(held.evt.comm) - 1);
  strncpy(held.evt.filename, path, TRACE_FILENAME_LEN - 1);
  held.evt.uid = uid; held.evt.flags = flags;
  trace_open_severity(&held.evt);
  printf("%d\n", trace_open_kill_match());
}
int main(void) {
`+calls.String()+"  return 0;\n}\n")

	got := strings.Fields(out)
	if len(got) != len(order) {
		t.Fatalf("%d results for %d calls", len(got), len(order))
	}
	pe := &PolicyEngine{}
	for i, at := range order {
		set, name := at[0], at[1]
		passed := got[i] == "1"
		if w, ok := want[set][name]; ok && w != passed {
			t.Errorf("%s: %s: candidate = %t, want %t", set, name, passed, w)
		}
		for _, p := range sets[set] {
			if !passed && pe.matchPolicy(p, cases[name].view()) {
				t.Errorf("%s: %s: a policy matches an open the kernel rules out", set, name)
			}
		}
	}
}
