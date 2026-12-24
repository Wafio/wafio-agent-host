package ebpf

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Kill-candidate routing
//
// A process that floods cheap events (openat at INFO) can fill the shared
// ring, and the event that should trigger its userspace kill is then dropped
// like any other, only counted. The trace object has a small second ring,
// trace_priority_events: submit_event routes an event there when
// trace_priority_rules says some enabled Kill policy evaluated in userspace
// could select it (event type, minimum severity), or when the kernel already
// killed for it. A full priority ring falls back to the shared ring; the
// per-CPU trace_priority_stats count routed / full / lost, and a rise in the
// drop counters becomes an alert event.

// killCandidateRoutes returns, per trace event type, the lowest severity at
// which an enabled Kill policy could select an event of that type. Only
// connect and sendto carry a destination, so a policy with match_dest_ip
// selects nothing else.
func killCandidateRoutes(policies map[uint32]*EnforcementPolicy) map[uint32]uint32 {
	nameToType := make(map[string]uint32, len(TraceEventTypes))
	for et, info := range TraceEventTypes {
		nameToType[info.Name] = et
	}
	routes := make(map[uint32]uint32)
	for _, p := range policies {
		if !p.Enabled || ParseActionName(p.Action) != ActionKill {
			continue
		}
		var types []uint32
		if len(p.EventTypes) == 0 {
			for et := uint32(1); et <= TraceEventMax; et++ {
				types = append(types, et)
			}
		} else {
			for _, name := range p.EventTypes {
				if et, ok := nameToType[strings.ToLower(strings.TrimSpace(name))]; ok {
					types = append(types, et)
				}
			}
		}
		destIP := strings.TrimSpace(p.MatchDestIP) != ""
		sev := ParseSeverityName(p.MinSeverity)
		for _, et := range types {
			if destIP && et != TraceConnect && et != TraceSendto {
				continue
			}
			if cur, ok := routes[et]; !ok || sev < cur {
				routes[et] = sev
			}
		}
	}
	return routes
}

// killRoutes is what the kernel needs to route kill candidates: per event
// type the lowest severity (absent = not a candidate), and the openat
// final-component names (killCandidateOpenNames); plus the openat path
// components it must not shed for ring headroom (shedKeepNames).
type killRoutes struct {
	Types map[uint32]uint32
	// FullTypes: the types that a Kill policy with full coverage selects.
	FullTypes map[uint32]uint32
	OpenNames map[string]uint8
	KeepNames map[string]uint8
	// LSM: the BPF-LSM tables of the Kill policies (lsm_policy.go).
	LSM lsmTables
	// Accept: a policy can match the events of accept().
	Accept bool
	// OpenFiles: a policy is matched on the file an open reached.
	OpenFiles bool
	// Unlinks, Renames: a policy can match an unlink, or a rename or link, through io_uring.
	Unlinks, Renames bool
	// Blocking: BPF-LSM is attached (writeKillRoutes).
	Blocking bool
}

// What the probes on demand wait for (traceProbe.onDemand).
func (r killRoutes) needAccepts() bool      { return r.Accept }
func (r killRoutes) needOpenFiles() bool    { return r.OpenFiles }
func (r killRoutes) needUnlinks() bool      { return r.Unlinks || r.refuses(lsmHookUnlink) }
func (r killRoutes) needRenames() bool      { return r.Renames || r.refuses(lsmHookRename) }
func (r killRoutes) needRefusedSends() bool { return r.Blocking }

// refuses reports whether BPF-LSM refuses an operation of the hook for some Kill policy.
func (r killRoutes) refuses(hook int) bool { return r.Blocking && r.LSM.Ctl.HookMask[hook] != 0 }

// traceRuleFull (TRACE_PRIO_RULE_FULL) is the enabled value of a type in FullTypes.
const traceRuleFull uint32 = 2

// fullPolicyMatches reports whether a policy with full coverage can match an event of
// the type whose severity is maxSev at most.
func fullPolicyMatches(policies map[uint32]*EnforcementPolicy, eventType, maxSev uint32) bool {
	for _, p := range policies {
		if fullCoverage(p) && p.Enabled && ParseSeverityName(p.MinSeverity) <= maxSev &&
			(len(p.EventTypes) == 0 || slices.ContainsFunc(p.EventTypes, func(n string) bool {
				return strings.EqualFold(n, TraceEventTypes[eventType].Name)
			})) {
			return true
		}
	}
	return false
}

// killCandidateOpenNames returns the path component names that make an
// openat a kill candidate at any kernel severity. The kernel raises openat
// severity on an exact path only; the agent cleans and resolves the path
// first (/etc/./shadow, "shadow" opened from /etc, /etc/./sudoers.d/x) and
// may raise it to what a Kill policy waits for. So for every enabled Kill
// policy that selects openat above INFO (at INFO every openat is routed by
// type already) with a match_filename, the last component of each term is
// listed. The kernel routes an openat whose final component is listed, or,
// opened for writing, any of whose components is (a directory term:
// /etc/sudoers.d/, /proc/, raised by the agent only for a write). A policy
// with no match_filename gets the names of the files the agent raises to its
// severity (raisedOpenNames). The value says which paths the name routes.
func killCandidateOpenNames(policies map[uint32]*EnforcementPolicy) map[string]uint8 {
	names := make(map[string]uint8)
	for _, p := range policies {
		if !p.Enabled || ParseActionName(p.Action) != ActionKill ||
			strings.TrimSpace(p.MatchDestIP) != "" || ParseSeverityName(p.MinSeverity) == SevInfo {
			continue
		}
		if len(p.EventTypes) > 0 && !slices.ContainsFunc(p.EventTypes, func(n string) bool {
			return strings.EqualFold(strings.TrimSpace(n), TraceEventTypes[TraceOpen].Name)
		}) {
			continue
		}
		if p.MatchFilename == "" {
			for name, paths := range raisedOpenNames(ParseSeverityName(p.MinSeverity), fullCoverage(p)) {
				if names[name] != traceNameAny {
					names[name] = paths
				}
			}
			continue
		}
		for _, term := range strings.Split(p.MatchFilename, ",") {
			if name := finalPathComponent(term); name != "" {
				names[name] = traceNameAny
			}
		}
	}
	return names
}

// The values of trace_priority_names: the name routes any path, a relative one only
// (TRACE_NAME_RELATIVE) or, as the last component too, a write only (TRACE_NAME_WRITE).
const (
	traceNameAny      uint8 = 1
	traceNameRelative uint8 = 2
	traceNameWrite    uint8 = 3
)

// raisedOpenNames lists the files that sensitiveOpenSeverity and
// relativeSensitiveSeverity can raise to minSev or above and that are worth
// routing by name. Directory names (etc, proc, sys) are left out: the kernel
// routes every write below a listed component. passwd, sudoers and sudoers.d route a write
// only, for a policy with full coverage: their opens keep the result (TRACE_OPEN_FILE).
// gshadow and master.passwd are raised for a relative path only.
func raisedOpenNames(minSev uint32, full bool) map[string]uint8 {
	if minSev > SevHigh {
		return nil
	}
	names := map[string]uint8{"shadow": traceNameAny}
	if full {
		names["passwd"], names["sudoers"], names["sudoers.d"] = traceNameWrite, traceNameWrite, traceNameWrite
	}
	if minSev <= SevMedium {
		names["gshadow"], names["master.passwd"] = traceNameRelative, traceNameRelative
	}
	return names
}

// finalPathComponent returns the lowercased last component of a filename
// term ("/etc/shadow" → "shadow", "/etc/sudoers.d/" → "sudoers.d"), or "".
func finalPathComponent(term string) string {
	t := strings.TrimRight(strings.ToLower(strings.TrimSpace(term)), "/")
	if i := strings.LastIndexByte(t, '/'); i >= 0 {
		t = t[i+1:]
	}
	if t == "." || t == ".." {
		return ""
	}
	return t
}

// traceNameHash is the key of trace_priority_names: FNV-1a 64 of name with
// ASCII A-Z lowercased, exactly as trace_final_name_hash computes it in the
// kernel over an event's final path component.
func traceNameHash(name string) uint64 {
	const (
		offset = 0xcbf29ce484222325
		prime  = 0x100000001b3
	)
	h := uint64(offset)
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			c |= 0x20
		}
		h = (h ^ uint64(c)) * prime
	}
	return h
}

// SetKillCandidateRouting wires the kernel priority-rule map writer. It is
// called at once and after every policy change with the full route set
// (absent types are not candidates). A nil fn disables routing updates.
func (pe *PolicyEngine) SetKillCandidateRouting(fn func(routes killRoutes)) {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	pe.killRouting = fn
	pe.syncKillRoutingLocked()
}

// syncKillRoutingLocked pushes the current routes. Best effort: a failed map
// write only costs the priority lane (events still reach the shared ring),
// so it never rolls back a policy change; the writer logs it.
// Must be called with pe.mu held.
func (pe *PolicyEngine) syncKillRoutingLocked() {
	if pe.killRouting == nil {
		return
	}
	full := maps.Clone(pe.policies)
	maps.DeleteFunc(full, func(_ uint32, p *EnforcementPolicy) bool { return !fullCoverage(p) })
	pe.killRouting(killRoutes{
		Types:     killCandidateRoutes(pe.policies),
		FullTypes: killCandidateRoutes(full),
		OpenNames: killCandidateOpenNames(pe.policies),
		KeepNames: shedKeepNames(pe.policies),
		LSM:       compileLSMTables(pe.policies),
		Accept:    fullPolicyMatches(pe.policies, TraceAccept, SevInfo),
		OpenFiles: fullPolicyMatches(pe.policies, TraceOpen, SevHigh),
		Unlinks:   fullPolicyMatches(pe.policies, TraceUnlink, SevMedium),
		Renames:   fullPolicyMatches(pe.policies, TraceRename, SevMedium),
	})
}

// traceLossCounters are the kernel drop counters of the trace object:
// trace_stats[0] (shared ring full) and trace_priority_stats (priority ring
// full, kill candidate lost with both rings full).
type traceLossCounters struct {
	BulkLost     uint64
	PriorityFull uint64
	PriorityLost uint64
}

// traceLossDelta is cur-prev for a monotonic counter; a counter that went
// backwards restarted (new trace object), so cur itself is the delta.
func traceLossDelta(prev, cur uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return cur
}

// traceLossAlert builds the alert event for drops since the previous check,
// or false when nothing new was dropped. A lost kill candidate is HIGH (a
// userspace kill policy may not have fired), a shared-ring drop MEDIUM, and
// a priority-ring overflow that the shared ring still took LOW.
func traceLossAlert(prev, cur traceLossCounters, now time.Time) (TraceEvent, bool) {
	bulk := traceLossDelta(prev.BulkLost, cur.BulkLost)
	full := traceLossDelta(prev.PriorityFull, cur.PriorityFull)
	lost := traceLossDelta(prev.PriorityLost, cur.PriorityLost)
	if bulk == 0 && full == 0 && lost == 0 {
		return TraceEvent{}, false
	}
	sev := SevLow
	if bulk > 0 {
		sev = SevMedium
	}
	if lost > 0 {
		sev = SevHigh
	}
	var parts []string
	if lost > 0 {
		parts = append(parts, fmt.Sprintf("%d kill-candidate events lost with both rings full; a userspace kill policy may not have fired", lost))
	}
	if full > 0 {
		parts = append(parts, fmt.Sprintf("%d kill-candidate events overflowed the priority ring", full))
	}
	if bulk > 0 {
		parts = append(parts, fmt.Sprintf("%d events dropped from the shared ring", bulk))
	}
	return TraceEvent{
		EventName:    traceLossEventName,
		Category:     "security",
		Severity:     sev,
		SeverityName: severityName(sev),
		Timestamp:    now.UTC().Format(time.RFC3339),
		Description:  "trace event loss since the last check: " + strings.Join(parts, "; "),
	}, true
}

const (
	// traceShedHighStreak: consecutive checks with shedding (one check per
	// traceLossCheckInterval, so 60 s) after which the shed event is HIGH: a
	// burst (package install, build) ends within seconds, a flood kept up to
	// hide activity does not.
	traceShedHighStreak = 6
	// traceShedHighCount: events shed in one check that make the event HIGH
	// at once, a rate of 10,000 events a second over the 10 s between checks.
	// It is a rate threshold, not a share of the ring: the size of the ring
	// follows the memory of the host (ComputeMapSizes).
	traceShedHighCount = 100_000

	// traceShedShare (TRACE_SHED_SHARE) is the index of trace_shed_stats, beside
	// the event types, for events of any severity over the share of one user in
	// one cgroup (TRACE_SHARE_PER_SEC) while a ring is nearly full.
	traceShedShare uint32 = 0
)

// traceShedAlert builds the security event for events the kernel shed for
// shared-ring headroom since the previous check (trace_shed_stats), or false
// when none were. Shedding keeps the ring for MEDIUM+ events, kill
// candidates and the events the agent or ingest would raise (trace_open_keep)
// while the reader is behind, but what it sheds is gone: an escalate rule, a
// correlation stage or an Alert policy without a filename can no longer see
// it. A flood of cheap events is how an attacker would push the ring there,
// so the shed is reported like a loss (≤ 1 event per check): MEDIUM, HIGH
// once it has lasted traceShedHighStreak checks (streak counts consecutive
// checks with shedding, this one included) or reached traceShedHighCount.
func traceShedAlert(prev, cur map[uint32]uint64, streak int, now time.Time) (TraceEvent, bool) {
	var total uint64
	types := make([]uint32, 0, len(cur))
	for et := range cur {
		types = append(types, et)
	}
	slices.Sort(types)
	var parts []string
	for _, et := range types {
		d := traceLossDelta(prev[et], cur[et])
		if d == 0 {
			continue
		}
		total += d
		if et != traceShedShare {
			parts = append(parts, fmt.Sprintf("%s=%d", TraceEventTypes[et].Name, d))
		}
	}
	over := traceLossDelta(prev[traceShedShare], cur[traceShedShare])
	if total == 0 {
		return TraceEvent{}, false
	}
	sev := SevMedium
	if streak >= traceShedHighStreak || total >= traceShedHighCount || over > 0 {
		sev = SevHigh
	}
	desc := fmt.Sprintf("trace ring headroom: %d low-severity events shed since the last check (%s)", total-over, strings.Join(parts, " "))
	if over > 0 {
		desc += fmt.Sprintf(", and %d events of any severity from users who sent more than their share", over)
	}
	if streak > 1 {
		desc += fmt.Sprintf(", shedding for %d consecutive checks", streak)
	}
	desc += "; the trace reader is behind - a flood of low-severity events can hide activity. MEDIUM and higher events, kill candidates, credential changes and events the agent or ingest may raise are kept"
	return TraceEvent{
		EventName:    traceShedEventName,
		Category:     "security",
		Severity:     sev,
		SeverityName: severityName(sev),
		Timestamp:    now.UTC().Format(time.RFC3339),
		Description:  desc,
	}, true
}

// shedKeepNames is what the agent writes to trace_keep_names: the built-in
// names plus the last component of each narrowing filename term
// (filenameTermNarrows) of an enabled Kill, Alert or Simulate policy that may
// select openat (those act in userspace on the exported event; a term ending
// in "/" names a directory, kept for any file below it). Policies with
// match_dest_ip select no openat.
func shedKeepNames(policies map[uint32]*EnforcementPolicy) map[string]uint8 {
	names := maps.Clone(traceKeepBuiltin)
	for _, p := range policies {
		if !p.Enabled || p.MatchFilename == "" || strings.TrimSpace(p.MatchDestIP) != "" {
			continue
		}
		switch ParseActionName(p.Action) {
		case ActionKill, ActionAlert, ActionSimulate:
		default:
			continue
		}
		if len(p.EventTypes) > 0 && !slices.ContainsFunc(p.EventTypes, func(n string) bool {
			return strings.EqualFold(strings.TrimSpace(n), TraceEventTypes[TraceOpen].Name)
		}) {
			continue
		}
		for _, term := range matchTerms(p.MatchFilename) {
			// A term that does not narrow (e.g. "/usr/", "lib", "/tmp/")
			// would exempt nearly every path from shedding and fill the
			// push queue's watched class.
			if !filenameTermNarrows(term) {
				continue
			}
			name := finalPathComponent(term)
			if name == "" {
				continue
			}
			flag := traceKeepName
			if strings.HasSuffix(term, "/") {
				flag = traceKeepDir
			}
			names[name] |= flag
		}
	}
	return names
}

// traceKeepNameKeys hashes shedKeepNames into trace_keep_names entries; two
// names with one hash share their bits.
func traceKeepNameKeys(names map[string]uint8) map[uint64]uint8 {
	keys := make(map[uint64]uint8, len(names))
	for name, flag := range names {
		keys[traceNameHash(name)] |= flag
	}
	return keys
}
