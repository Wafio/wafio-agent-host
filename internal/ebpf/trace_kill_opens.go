package ebpf

import (
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// The kernel routes an open as a kill candidate only when an enabled Kill policy can
// match it (trace_open_kill_match). The tables it reads hold what matchPolicy asks of
// an open, or less: a term is looked for as a part of the process name or path.

// TRACE_KILL_* of wafio_trace.h.
const (
	traceKillSlots        = 16
	traceKillUsed  uint32 = 1
	traceKillUID   uint32 = 2
	traceKillFull  uint32 = 4
)

// killOpens is struct trace_kill_opens (wafio_trace.h).
type killOpens struct {
	All        uint32
	_          uint32
	CommStarts uint64
	PathStarts uint64
	CommTable  [256]uint64
	PathTable  [256]uint64
	Slots      [traceKillSlots]killOpenSlot
}

// killOpenSlot is struct trace_kill_slot.
type killOpenSlot struct {
	CommEnds    uint64
	PathEnds    uint64
	UID         uint32
	MinSeverity uint32
	Flags       uint32
	_           uint32
}

// compileKillOpens lists who and what the enabled Kill policies can match an open of.
// An open has no destination, so a policy with a port or address matches none.
func compileKillOpens(policies map[uint32]*EnforcementPolicy) killOpens {
	var out killOpens
	var selected []*EnforcementPolicy
	var commTerms, pathTerms []string
	for _, id := range slices.Sorted(maps.Keys(policies)) {
		p := policies[id]
		if !p.Enabled || ParseActionName(p.Action) != ActionKill || !selectsOpen(p) ||
			p.MatchDestPort != "" || strings.TrimSpace(p.MatchDestIP) != "" {
			continue
		}
		selected = append(selected, p)
		commTerms = append(commTerms, killCommTerms(p)...)
		pathTerms = append(pathTerms, matchTerms(p.MatchFilename)...)
	}
	if len(selected) > traceKillSlots {
		// shortcut: above 16 such policies every open stays a candidate; merge slots when a host needs more.
		out.All = 1
		return out
	}
	var commEnds, pathEnds map[string]uint64
	out.CommStarts, commEnds = packKillTerms(commTerms, &out.CommTable)
	out.PathStarts, pathEnds = packKillTerms(pathTerms, &out.PathTable)
	// ends is 0, any text, when a term of the list is not in the table.
	ends := func(terms []string, in map[string]uint64) (bits uint64) {
		for _, t := range terms {
			if in[t] == 0 {
				return 0
			}
			bits |= in[t]
		}
		return bits
	}
	for i, p := range selected {
		s := &out.Slots[i]
		s.CommEnds = ends(killCommTerms(p), commEnds)
		s.PathEnds = ends(matchTerms(p.MatchFilename), pathEnds)
		s.MinSeverity = ParseSeverityName(p.MinSeverity)
		s.Flags = traceKillUsed
		if p.MatchUID != nil {
			s.UID, s.Flags = *p.MatchUID, s.Flags|traceKillUID
		}
		if fullCoverage(p) {
			s.Flags |= traceKillFull
		}
	}
	return out
}

// killCommTerms is the comm terms of p as long as a process name gets.
func killCommTerms(p *EnforcementPolicy) []string {
	terms := matchTerms(p.MatchComm)
	for i, t := range terms {
		terms[i] = truncateComm(t)
	}
	return terms
}

// selectsOpen reports whether the event types of p include openat.
func selectsOpen(p *EnforcementPolicy) bool {
	return len(p.EventTypes) == 0 || slices.ContainsFunc(p.EventTypes, func(n string) bool {
		return strings.EqualFold(strings.TrimSpace(n), TraceEventTypes[TraceOpen].Name)
	})
}

// packKillTerms puts the terms into the 64 bits of one shift-and table and returns
// the first bit of each and, per term, its last one. When they do not all fit, each
// keeps as much of its end as the others leave: a text that holds a term holds its
// end too. A term that is not ASCII is left out, the kernel lower-cases ASCII only.
func packKillTerms(terms []string, table *[256]uint64) (starts uint64, ends map[string]uint64) {
	terms = slices.DeleteFunc(slices.Sorted(slices.Values(terms)), func(t string) bool {
		return strings.ContainsFunc(t, func(r rune) bool { return r >= utf8.RuneSelf })
	})
	terms = slices.Compact(terms)
	width := 64
	for ; width > 0; width-- {
		total := 0
		for _, t := range terms {
			total += min(len(t), width)
		}
		if total <= 64 {
			break
		}
	}
	ends = make(map[string]uint64, len(terms))
	if width == 0 {
		return 0, ends
	}
	at := 0
	for _, t := range terms {
		part := t[len(t)-min(len(t), width):] // matchTerms lower-cased it
		starts |= 1 << at
		for i := 0; i < len(part); i++ {
			c := part[i]
			table[c] |= 1 << at
			if c >= 'a' && c <= 'z' {
				table[c-'a'+'A'] |= 1 << at
			}
			at++
		}
		ends[t] = 1 << (at - 1)
	}
	return starts, ends
}
