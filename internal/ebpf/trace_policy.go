package ebpf

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PolicyEngine evaluates and stores the runtime enforcement policies.
//
// Supports two enforcement layers:
//  1. Kernel (BPF): Fast-path per-event-type rules pushed to trace_enforce_map.
//     Used for "kill on any module_load" type rules. Instant, no userspace delay.
//  2. Userspace (Go): Rich matching on comm, filename, UID, severity.
//     Used for regex/substring policies. Slight latency but more flexible.
//     Kill is delivered by the TraceManager: pidfd_send_signal(SIGKILL) after
//     verifying the process start time, else a deferred in-kernel request
//     fired at the process's next traced syscall. Protected processes are
//     never targeted (trace_protect.go).
type PolicyEngine struct {
	mu             sync.RWMutex
	policies       map[uint32]*EnforcementPolicy
	nextID         uint32
	enforcementLog []EnforcementLogEntry
	logFrom        logPositions
	// sentLog holds the entries already sent, oldest first, for the local view.
	// With enforcementLog it stays within maxLogEntries.
	sentLog           []EnforcementLogEntry
	sentFrom          logPositions
	maxLogEntries     int
	droppedLogEntries uint64
	lastLogTime       time.Time
	logRev            uint64 // the newest EnforcementLogEntry.rev
	// failedKills tells a repeated failed kill from the first one.
	failedKills repeatFilter
	// spared tells the first event of a process that a Kill policy spared.
	spared repeatFilter

	// sentBeforeOutcome remembers kill entries that left the log before their
	// signal outcome (a kernel request, or a userspace kill past
	// killOutcomeHold), so the deferred_outcome record that follows carries
	// their name; sentBeforeOutcomeOrder evicts the oldest past maxLogEntries.
	sentBeforeOutcome      map[outcomeKey]EnforcementLogEntry
	sentBeforeOutcomeOrder []outcomeKey
	// holdReleased: the agent is stopping, every entry may be sent now.
	holdReleased bool

	// Callback to push kernel-level rules to BPF map
	pushKernelRule   func(eventType uint32, rule TraceEnforceRuleBPF) error
	removeKernelRule func(eventType uint32) error

	// killRouting writes the kernel kill-candidate routes (see
	// trace_priority.go) after every policy change.
	killRouting func(routes killRoutes)

	// inForce is, per policy ID, the Kill policies in force, each as it matches
	// since a kernel time; past, the versions gone, the oldest first. Events are
	// read after they happen (retimeLocked, killedAtLocked).
	inForce map[uint32]killVersion
	past    []killVersion
	// clock reads the clock the kernel stamps events with; nil keeps no times.
	clock func() uint64
}

// killVersion is a Kill policy as it matched from one kernel time to another.
type killVersion struct {
	policy   EnforcementPolicy
	from, to uint64 // to is 0 while in force
}

// The bound of the versions kept. An event older than them is not killed for a
// version that is no longer kept. A repeated push adds none.
const (
	pastVersionsKept = 1024
	pastVersionsAge  = uint64(10 * time.Minute)
)

// versionOf is p without its notes, counters and kernel mode, which a repeated
// push can carry otherwise than the stored policy has them.
func versionOf(p EnforcementPolicy) EnforcementPolicy {
	p.Name, p.Description, p.Severity, p.Tags = "", "", "", nil
	p.MITRETechniqueID, p.MITRETechniqueName, p.MITRETactic = "", "", ""
	p.CreatedAt, p.UpdatedAt, p.HitCount = "", "", 0
	p.KernelEnforce, p.KernelEnforceRequested, p.AutoDowngraded, p.EnforcementMode = false, false, false, ""
	return p
}

// now is the time of the clock the kernel stamps events with, 0 without one.
func (pe *PolicyEngine) now() uint64 {
	if pe.clock == nil {
		return 0
	}
	return pe.clock()
}

// retimeLocked records the Kill policies of the set that came at now: a version
// that stays keeps its time, one that went is kept for the events of its time.
func (pe *PolicyEngine) retimeLocked(now uint64) {
	inForce := make(map[uint32]killVersion, len(pe.policies))
	for id, p := range pe.policies {
		if p.Enabled && ParseActionName(p.Action) == ActionKill {
			inForce[id] = killVersion{policy: versionOf(*p), from: now}
		}
	}
	for id, old := range pe.inForce {
		if v, ok := inForce[id]; ok && reflect.DeepEqual(v.policy, old.policy) {
			inForce[id] = old
			continue
		}
		old.to = now
		pe.past = append(pe.past, old)
	}
	pe.inForce = inForce
	for len(pe.past) > 0 && (len(pe.past) > pastVersionsKept || pe.past[0].to+pastVersionsAge < now) {
		pe.past = pe.past[1:]
	}
}

// version is the policy of id as it matches now, the zero one when it is gone.
func (pe *PolicyEngine) version(id uint32) (v EnforcementPolicy) {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	if p := pe.policies[id]; p != nil {
		v = versionOf(*p)
	}
	return v
}

// killsNow reports whether a Kill of the policy was is still wanted: the policy
// with its ID kills, or one with another ID matches what it matched.
func (pe *PolicyEngine) killsNow(was EnforcementPolicy) bool {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	for id, p := range pe.policies {
		if !p.Enabled || ParseActionName(p.Action) != ActionKill {
			continue
		}
		v := versionOf(*p)
		v.ID = was.ID
		if id == was.ID || reflect.DeepEqual(v, was) {
			return true
		}
	}
	return false
}

// takeLocked reports whether p matches an event, and whether certainly enough
// for a Kill policy to kill; standard and full are those of evaluate.
func (pe *PolicyEngine) takeLocked(p *EnforcementPolicy, evt, standard *TraceEvent, marks recordMarks, full **fullReading) (matched, certain bool) {
	if standard != nil && pe.matchPolicy(p, *standard) {
		return true, true
	}
	// The other readings of an event count for full coverage only.
	if !fullCoverage(p) {
		return false, false
	}
	if *full == nil {
		*full = readFully(evt, standard, marks)
	}
	return pe.matchFull(p, *full)
}

// killedAtLocked reports whether a Kill policy that was in force at the kernel
// time at, and is gone or changed since, kills for the event. Those in force
// now are evaluate's own loop.
func (pe *PolicyEngine) killedAtLocked(at uint64, evt, standard *TraceEvent, marks recordMarks, full **fullReading) bool {
	for i := range pe.past {
		if v := &pe.past[i]; v.from <= at && at < v.to {
			if matched, certain := pe.takeLocked(&v.policy, evt, standard, marks, full); matched && certain {
				return true
			}
		}
	}
	return false
}

func NewPolicyEngine() *PolicyEngine {
	return &PolicyEngine{
		policies:      make(map[uint32]*EnforcementPolicy),
		nextID:        1,
		maxLogEntries: 2000,
	}
}

// SetKernelCallbacks sets the functions used to push/remove enforcement rules
// to/from the BPF trace_enforce_map.
func (pe *PolicyEngine) SetKernelCallbacks(
	push func(eventType uint32, rule TraceEnforceRuleBPF) error,
	remove func(eventType uint32) error,
) {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	pe.pushKernelRule = push
	pe.removeKernelRule = remove
}

// policyHasComplexMatch returns true if the policy uses match criteria that
// kernel BPF cannot evaluate (comm/filename substring, UID). Such policies
// must be evaluated in userspace only.
func policyHasComplexMatch(p *EnforcementPolicy) bool {
	return p.MatchComm != "" || p.MatchFilename != "" || p.MatchUID != nil || p.MatchDestPort != "" ||
		p.MatchDestIP != ""
}

// policyDestIP parses MatchDestIP as validation accepts it (trimmed, IPv4 or
// IPv4-mapped IPv6) into its plain IPv4 form. ok is false when the field is
// empty or does not parse.
func policyDestIP(matchDestIP string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(matchDestIP))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// eventDestIP returns the destination address of an event that has one:
// connect and sendto name the peer they send to. bind carries a local address
// and other events none, so they never match a destination-IP policy. An
// IPv4-mapped IPv6 destination (a dual-stack socket reaching an IPv4 peer)
// comes back in its IPv4 form; any other IPv6 address never equals an IPv4
// policy address.
func eventDestIP(evt TraceEvent) (netip.Addr, bool) {
	if !strings.EqualFold(evt.EventName, "connect") && !strings.EqualFold(evt.EventName, "sendto") {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(evt.Addr)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// normalizeEnforcementMode sets KernelEnforceRequested, AutoDowngraded,
// EnforcementMode, and (if needed) clears KernelEnforce on policies that
// cannot actually run in the kernel. Call this before inserting into the
// map so the stored record reflects the effective state.
func normalizeEnforcementMode(p *EnforcementPolicy) {
	// Remember what the user originally asked for
	p.KernelEnforceRequested = p.KernelEnforce

	// An older control plane can still send action "block"; nothing denies a connect any more, so it acts as alert.
	if ParseActionName(p.Action) == ActionBlock {
		p.Action = "alert"
	}

	// Simulate (dry-run) is a pure userspace concept: the kernel only knows
	// alert/kill. Force userspace mode for simulate so we can log "would-have"
	// without ever firing bpf_send_signal.
	isSimulate := strings.EqualFold(p.Action, "simulate") ||
		strings.EqualFold(p.Action, "dryrun") || strings.EqualFold(p.Action, "dry-run") ||
		strings.EqualFold(p.Action, "shadow")

	// Auto-downgrade: kernel can only match on event_type + severity.
	// Anything using comm/filename/uid/port/dest-ip must run in userspace. Same for simulate.
	if p.KernelEnforce && isSimulate {
		p.KernelEnforce = false
		p.AutoDowngraded = true
	} else if p.KernelEnforce && policyHasComplexMatch(p) {
		p.KernelEnforce = false
		p.AutoDowngraded = true
	} else {
		p.AutoDowngraded = false
	}

	switch {
	case p.KernelEnforce:
		p.EnforcementMode = "kernel"
	case p.AutoDowngraded:
		p.EnforcementMode = "downgraded"
	default:
		p.EnforcementMode = "userspace"
	}
}

// clonePolicy isolates mutable criteria so callers cannot change enforcement
// without validation and kernel synchronization under the engine lock.
func clonePolicy(p EnforcementPolicy) EnforcementPolicy {
	p.EventTypes = append([]string(nil), p.EventTypes...)
	p.Tags = append([]string(nil), p.Tags...)
	if p.MatchUID != nil {
		uid := *p.MatchUID
		p.MatchUID = &uid
	}
	return p
}

// ReplacePolicies applies an authoritative snapshot while preserving server IDs.
// Userspace replacement is atomic. Kernel maps are updated entry by entry;
// an error restores the previous desired snapshot and reports rollback errors.
func (pe *PolicyEngine) ReplacePolicies(policies []EnforcementPolicy) error {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	next := make(map[uint32]*EnforcementPolicy, len(policies))
	nextID := pe.nextID
	for _, p := range policies {
		if err := ValidateEnforcementPolicy(p); err != nil {
			return err
		}
		// A snapshot without match_comm_mode comes from a control plane that
		// predates it: those policies were written for substring matching.
		if p.MatchCommMode == "" {
			p.MatchCommMode = CommMatchSubstring
		}
		if p.ID == 0 || p.ID == ^uint32(0) || p.Name == "" {
			return fmt.Errorf("invalid policy identity or name")
		}
		if _, exists := next[p.ID]; exists {
			return fmt.Errorf("duplicate policy ID %d", p.ID)
		}
		normalizeEnforcementMode(&p)
		p = clonePolicy(p)
		if old := pe.policies[p.ID]; old != nil {
			p.HitCount = old.HitCount
		}
		next[p.ID] = &p
		if p.ID >= nextID {
			nextID = p.ID + 1
		}
	}
	now := pe.now()
	previous := pe.policies
	pe.policies = next
	if err := pe.syncKernelRulesLocked(); err != nil {
		pe.policies = previous
		if rollback := pe.syncKernelRulesLocked(); rollback != nil {
			return fmt.Errorf("apply policies: %w; rollback: %v", err, rollback)
		}
		return err
	}
	pe.nextID = nextID
	pe.retimeLocked(now)
	return nil
}

func (pe *PolicyEngine) AddPolicy(p EnforcementPolicy) (*EnforcementPolicy, error) {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	if err := ValidateEnforcementPolicy(p); err != nil {
		return nil, err
	}
	if p.Action == "" {
		p.Action = "monitor"
	}
	DefaultCommMatchMode(&p, "") // new policies compare whole words

	// Normalize enforcement mode (may auto-downgrade kernel → userspace)
	normalizeEnforcementMode(&p)

	since := pe.now()
	now := time.Now().UTC().Format(time.RFC3339)
	p.ID = pe.nextID
	pe.nextID++
	p.CreatedAt = now
	p.UpdatedAt = now
	p.HitCount = 0

	p = clonePolicy(p)
	pe.policies[p.ID] = &p

	if err := pe.syncKernelRulesLocked(); err != nil {
		delete(pe.policies, p.ID)
		return nil, errors.Join(err, pe.syncKernelRulesLocked())
	}
	pe.retimeLocked(since)

	cp := clonePolicy(p)
	return &cp, nil
}

func (pe *PolicyEngine) UpdatePolicy(id uint32, p EnforcementPolicy) (*EnforcementPolicy, error) {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	if err := ValidateEnforcementPolicy(p); err != nil {
		return nil, err
	}

	existing, ok := pe.policies[id]
	if !ok {
		return nil, fmt.Errorf("policy %d not found", id)
	}
	DefaultCommMatchMode(&p, existing.MatchCommMode) // an update without a mode keeps it
	p.EnforcementCoverage = cmp.Or(p.EnforcementCoverage, existing.EnforcementCoverage)

	// Normalize enforcement mode (may auto-downgrade kernel → userspace)
	normalizeEnforcementMode(&p)

	p.ID = id
	p.CreatedAt = existing.CreatedAt
	p.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	p.HitCount = existing.HitCount

	p = clonePolicy(p)
	since := pe.now()
	pe.policies[id] = &p

	if err := pe.syncKernelRulesLocked(); err != nil {
		pe.policies[id] = existing
		return nil, errors.Join(err, pe.syncKernelRulesLocked())
	}
	pe.retimeLocked(since)

	cp := clonePolicy(p)
	return &cp, nil
}

func (pe *PolicyEngine) DeletePolicy(id uint32) error {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	if _, ok := pe.policies[id]; !ok {
		return fmt.Errorf("policy %d not found", id)
	}

	since := pe.now()
	previous := pe.policies[id]
	delete(pe.policies, id)
	if err := pe.syncKernelRulesLocked(); err != nil {
		pe.policies[id] = previous
		return errors.Join(err, pe.syncKernelRulesLocked())
	}
	pe.retimeLocked(since)

	return nil
}

func (pe *PolicyEngine) GetPolicy(id uint32) (*EnforcementPolicy, error) {
	pe.mu.RLock()
	defer pe.mu.RUnlock()

	p, ok := pe.policies[id]
	if !ok {
		return nil, fmt.Errorf("policy %d not found", id)
	}

	cp := clonePolicy(*p)
	return &cp, nil
}

func (pe *PolicyEngine) ListPolicies() []EnforcementPolicy {
	pe.mu.RLock()
	defer pe.mu.RUnlock()

	result := make([]EnforcementPolicy, 0, len(pe.policies))
	for _, id := range slices.Sorted(maps.Keys(pe.policies)) {
		result = append(result, clonePolicy(*pe.policies[id]))
	}
	return result
}

// Evaluate checks an event against all userspace policies and returns
// the highest-priority action to take. Also logs enforcement actions.
// Of the policies that match, the strongest action wins (kill, alert,
// simulate) and among equal actions the lowest policy ID; an action the kernel
// already applied stands unless a policy is stronger.
func (pe *PolicyEngine) Evaluate(evt TraceEvent) (action uint32, policyID uint32) {
	return pe.evaluate(&evt, &evt, recordMarks{})
}

// evaluate is Evaluate for an event that a policy without full coverage sees as
// standard, nil when it does not see it (policyView). marks are those of the ring record.
func (pe *PolicyEngine) evaluate(evt, standard *TraceEvent, marks recordMarks) (action uint32, policyID uint32) {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	var bestAction uint32 = evt.Action
	var bestPolicyID uint32
	var bestHeld bool // the winner is a Kill policy that only alerts here
	bestPri := ActionPriority(bestAction)
	var full *fullReading         // built for the first policy with full coverage
	var spared *EnforcementPolicy // a Kill policy that matches, and came too late for this event
	at := marks.at(evt)
	// What the versions of then say is the same for every policy: asked once.
	asked, killedThen := false, false

	for _, p := range pe.policies {
		if !p.Enabled || (evt.Action != ActionMonitor && p.ID == evt.PolicyID) {
			continue
		}

		matched, certain := pe.takeLocked(p, evt, standard, marks, &full)
		if !matched {
			continue
		}
		pAction := ParseActionName(p.Action)
		held := pAction == ActionKill && !certain
		if held {
			pAction = ActionAlert
		}
		// A Kill does not reach back to an event no Kill policy of its time was for.
		if pAction == ActionKill && at < pe.inForce[p.ID].from {
			if !asked {
				asked, killedThen = true, pe.killedAtLocked(at, evt, standard, marks, &full)
			}
			if !killedThen {
				if spared == nil || p.ID < spared.ID {
					spared = p
				}
				p.HitCount++
				continue
			}
		}
		// On a tie, the match that was not held back wins, then the lower ID.
		pri := ActionPriority(pAction)
		if pri > bestPri || pri == bestPri && bestPolicyID != 0 && (bestHeld && !held || bestHeld == held && p.ID < bestPolicyID) {
			bestAction = pAction
			bestPolicyID = p.ID
			bestPri = pri
			bestHeld = held
		}

		p.HitCount++
	}

	note, logged := "", true
	if spared != nil && bestAction != ActionKill {
		note = fmt.Sprintf("alert only, no kill: %q matches now, but no Kill policy is known to have covered this when it happened", spared.Name)
		if bestPolicyID == 0 || bestPri < ActionPriority(ActionAlert) {
			bestAction, bestPolicyID = ActionAlert, spared.ID
			// Events read late come in bulk: one entry for a process and policy.
			logged, _ = pe.spared.note(repeatKey{policyID: spared.ID, pid: evt.PID, start: evt.ProcessStartNs}, time.Now())
		}
	}

	// Log any non-monitor enforcement (simulate/alert/kill all produce audit entries)
	if bestAction != ActionMonitor && bestPolicyID > 0 && logged {
		policyName := ""
		var mitreID, mitreName, tactic, severity string
		var tags []string
		if p, ok := pe.policies[bestPolicyID]; ok {
			policyName = p.Name
			// Copy MITRE attribution onto the log entry. This denormalization
			// ensures the entry can be rendered in the UI / SIEM later even
			// if the policy is subsequently edited or deleted.
			mitreID = p.MITRETechniqueID
			mitreName = p.MITRETechniqueName
			tactic = p.MITRETactic
			severity = p.Severity
			tags = p.Tags
		}

		entry := EnforcementLogEntry{
			Timestamp:          pe.nextLogTimestampLocked(),
			PolicyID:           bestPolicyID,
			PolicyName:         policyName,
			Action:             actionName(bestAction),
			Success:            bestAction != ActionKill,
			Mode:               "userspace",
			Event:              *evt,
			MITRETechniqueID:   mitreID,
			MITRETechniqueName: mitreName,
			MITRETactic:        tactic,
			Severity:           severity,
			Tags:               tags,
		}
		if bestAction == ActionKill {
			entry.awaitingSince = time.Now()
		}
		if bestHeld {
			entry.FailureReason = "alert only, no kill: the path or argument that matched is not certain, or this call never kills"
		}
		entry.FailureReason = cmp.Or(note, entry.FailureReason)

		pe.appendLogLocked(entry)
	}

	return bestAction, bestPolicyID
}

// RecordKernelEnforcement appends an audit entry for a kernel-enforced event
// (action was decided and applied by bpf_send_signal before the event reached
// userspace). Called from trace_manager when evt.Action was already set by
// the kernel. Does NOT alter hit counts (those are incremented when the
// userspace Evaluate path runs on the same event).
func (pe *PolicyEngine) RecordKernelEnforcement(evt TraceEvent) {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	policyID := evt.PolicyID
	policyName := ""
	var mitreID, mitreName, tactic, severity string
	var tags []string
	if p, ok := pe.policies[policyID]; ok {
		policyName = p.Name
		// Also denormalize MITRE metadata for kernel-enforced matches so
		// the audit log has consistent attribution regardless of whether
		// the kill came from kernel (bpf_send_signal) or userspace path.
		mitreID = p.MITRETechniqueID
		mitreName = p.MITRETechniqueName
		tactic = p.MITRETactic
		severity = p.Severity
		tags = p.Tags
		// Count the kernel hit too so UI reflects reality
		p.HitCount++
	}

	entry := EnforcementLogEntry{
		Timestamp:          pe.nextLogTimestampLocked(),
		PolicyID:           policyID,
		PolicyName:         policyName,
		Action:             actionName(evt.Action),
		Success:            evt.Action != ActionKill || evt.SignalOutcome == "accepted",
		Mode:               "kernel",
		Event:              evt,
		MITRETechniqueID:   mitreID,
		MITRETechniqueName: mitreName,
		MITRETactic:        tactic,
		Severity:           severity,
		Tags:               tags,
	}
	if evt.Action == ActionKill && !entry.Success {
		entry.FailureReason = "signal outcome unknown (legacy trace object)"
		if evt.SignalOutcome == "failed" {
			entry.FailureReason = fmt.Sprintf("kernel signal helper failed: %d", evt.SignalError)
			if evt.SignalError == -1 {
				// enforce_check reports its own refusals (pid<=1, the agent,
				// trace_protected_tgids) as -1; the helper's EPERM is -1 too.
				entry.FailureReason = "kernel refused signal (-1): protected process or not permitted"
			}
		}
	}
	pe.markRepeat(&entry)
	pe.appendLogLocked(entry)
}

// matchPolicy checks if an event matches a policy's criteria.
func (pe *PolicyEngine) matchPolicy(p *EnforcementPolicy, evt TraceEvent) bool {
	if len(p.EventTypes) > 0 {
		matched := false
		for _, et := range p.EventTypes {
			if strings.EqualFold(et, evt.EventName) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if p.MinSeverity != "" {
		minSev := ParseSeverityName(p.MinSeverity)
		if evt.Severity < minSev {
			return false
		}
	}

	// Check comm (process name), case-insensitive, under MatchCommMode
	// (exact / word / substring). Supports a comma-separated list of
	// terms (OR logic): "nc, ncat, socat".
	// For execve/execveat events, bpf_get_current_comm() returns the calling
	// process's comm (e.g. "sh"), not the new program name. In that case also
	// compare against the basename of the executed filename (e.g. "dig" from
	// "/usr/bin/dig") so that policies like match_comm:"dig" work correctly.
	if p.MatchComm != "" {
		mode := effectiveCommMatchMode(p.MatchCommMode)
		commLower := strings.ToLower(evt.Comm)
		execveEvent := strings.EqualFold(evt.EventName, "execve") || strings.EqualFold(evt.EventName, "execveat")
		fileBaseLower := strings.ToLower(path.Base(evt.Filename))
		anyCommMatch := false
		for _, t := range matchTerms(p.MatchComm) {
			if commTermMatches(mode, t, commLower) || (execveEvent && evt.Filename != "" && commTermMatches(mode, t, fileBaseLower)) {
				anyCommMatch = true
				break
			}
		}
		if !anyCommMatch {
			return false
		}
	}

	// Check filename: case-insensitive substring match.
	// Supports comma-separated list of terms (OR logic): "/tmp/, /dev/shm/"
	if p.MatchFilename != "" {
		filenameLower := strings.ToLower(evt.Filename)
		anyFilenameMatch := false
		for term := range strings.SplitSeq(p.MatchFilename, ",") {
			t := strings.TrimSpace(strings.ToLower(term))
			if t == "" {
				continue
			}
			if strings.Contains(filenameLower, t) {
				anyFilenameMatch = true
				break
			}
		}
		if !anyFilenameMatch {
			return false
		}
	}

	if p.MatchUID != nil {
		if evt.UID != *p.MatchUID {
			return false
		}
	}

	// Check destination port (for connect / bind / listen events)
	// Supports comma-separated list of ports (OR logic): "4444, 1337, 443"
	if p.MatchDestPort != "" {
		eventPort := evt.Port
		anyPortMatch := false
		for _, term := range strings.Split(p.MatchDestPort, ",") {
			t := strings.TrimSpace(term)
			if t == "" {
				continue
			}
			if parsed, err := strconv.ParseUint(t, 10, 16); err == nil && uint16(parsed) == eventPort {
				anyPortMatch = true
				break
			}
		}
		if !anyPortMatch {
			return false
		}
	}

	// Check destination IP. Only an event whose destination parses and
	// equals the policy address matches; an event without one never does.
	if strings.TrimSpace(p.MatchDestIP) != "" {
		want, ok := policyDestIP(p.MatchDestIP)
		if !ok {
			return false
		}
		got, ok := eventDestIP(evt)
		if !ok || got != want {
			return false
		}
	}

	return true
}

// syncKernelRulesLocked pushes kernel enforcement rules to the BPF map.
// For each event type, we find the highest-action enabled kernel-enforce policy.
// Must be called with pe.mu held.
func (pe *PolicyEngine) syncKernelRulesLocked() error {
	if pe.pushKernelRule == nil || pe.removeKernelRule == nil {
		for _, p := range pe.policies {
			if p.KernelEnforce {
				downgradeToUserspace(p)
			}
		}
		pe.syncKillRoutingLocked()
		return nil
	}

	pe.downgradeOverlappingThresholdsLocked()
	bestRules := pe.bestKernelRulesLocked()

	for et := uint32(1); et <= TraceEventMax; et++ {
		if _, ok := bestRules[et]; !ok {
			if err := pe.removeKernelRule(et); err != nil {
				return fmt.Errorf("remove kernel policy %d: %w", et, err)
			}
		}
	}

	for et, rule := range bestRules {
		if err := pe.pushKernelRule(et, rule); err != nil {
			return fmt.Errorf("push kernel policy %d: %w", et, err)
		}
	}

	pe.syncKillRoutingLocked()
	return nil
}

func downgradeToUserspace(p *EnforcementPolicy) {
	p.KernelEnforce = false
	p.AutoDowngraded = true
	p.EnforcementMode = "downgraded"
}

// downgradeOverlappingThresholdsLocked moves to userspace every kernel policy
// that shares an event type with a policy of another severity threshold. A
// single BPF slot cannot represent both, and dropping a predicate silently
// would change what the policy matches.
func (pe *PolicyEngine) downgradeOverlappingThresholdsLocked() {
	candidates := make(map[uint32][]*EnforcementPolicy)
	for _, p := range pe.policies {
		if !p.Enabled || !p.KernelEnforce {
			continue
		}
		for et, info := range TraceEventTypes {
			if len(p.EventTypes) == 0 {
				candidates[et] = append(candidates[et], p)
				continue
			}
			for _, name := range p.EventTypes {
				if strings.EqualFold(name, info.Name) {
					candidates[et] = append(candidates[et], p)
					break
				}
			}
		}
	}
	for _, group := range candidates {
		if len(group) < 2 {
			continue
		}
		different := false
		for _, p := range group[1:] {
			if ParseSeverityName(p.MinSeverity) != ParseSeverityName(group[0].MinSeverity) {
				different = true
			}
		}
		if different {
			for _, p := range group {
				downgradeToUserspace(p)
			}
		}
	}
}

// bestKernelRulesLocked picks the rule of each event type's slot among the
// enabled kernel policies the kernel can evaluate.
func (pe *PolicyEngine) bestKernelRulesLocked() map[uint32]TraceEnforceRuleBPF {
	nameToType := make(map[string]uint32)
	for k, v := range TraceEventTypes {
		nameToType[v.Name] = k
	}

	bestRules := make(map[uint32]TraceEnforceRuleBPF)
	for _, p := range pe.policies {
		if !p.Enabled || !p.KernelEnforce {
			continue
		}
		// Safety: skip policies with complex match criteria the kernel can't evaluate
		if policyHasComplexMatch(p) {
			continue
		}

		rule := TraceEnforceRuleBPF{
			Enabled:     1,
			Action:      ParseActionName(p.Action),
			MinSeverity: ParseSeverityName(p.MinSeverity),
			PolicyID:    p.ID,
		}
		if len(p.EventTypes) == 0 {
			for et := uint32(1); et <= TraceEventMax; et++ {
				offerKernelRule(bestRules, et, rule)
			}
			continue
		}
		for _, name := range p.EventTypes {
			if et, ok := nameToType[strings.ToLower(name)]; ok {
				offerKernelRule(bestRules, et, rule)
			}
		}
	}
	return bestRules
}

// offerKernelRule gives rule the slot of an event type when the slot is empty,
// the rule's action is stronger, or the action is equal and the policy ID
// lower.
func offerKernelRule(best map[uint32]TraceEnforceRuleBPF, et uint32, rule TraceEnforceRuleBPF) {
	existing, ok := best[et]
	if !ok || ActionPriority(rule.Action) > ActionPriority(existing.Action) || (rule.Action == existing.Action && rule.PolicyID < existing.PolicyID) {
		best[et] = rule
	}
}

// markRepeat marks a kill that did not happen as a repeat when the same policy
// or chain failed to kill the same process for the same kind of event, at the
// same severity, within repeatWindow. Every entry is still sent; a full log
// gives the repeats up before anything else it shows.
func (pe *PolicyEngine) markRepeat(e *EnforcementLogEntry) {
	if e.Action != "kill" || e.Success {
		return
	}
	first, _ := pe.failedKills.note(repeatKey{policyID: e.PolicyID, pid: e.Event.PID, start: e.Event.ProcessStartNs,
		line: e.PolicyName, eventType: e.Event.EventType, severity: e.Event.Severity}, time.Now())
	e.repeat = e.repeat || !first
}

// appendLogLocked adds e. The log and the sent entries share maxLogEntries.
// Over it, a sent entry goes first, which the control plane already has. Either
// gives up the oldest entry of its lowest rank (logRank), e included, so a
// flood of cheap entries pushes out its own kind before a kill, and what was
// cleared goes before anything shown.
func (pe *PolicyEngine) appendLogLocked(e EnforcementLogEntry) {
	pe.logRev++
	e.rev = pe.logRev
	pe.enforcementLog = append(pe.enforcementLog, e)
	for len(pe.enforcementLog)+len(pe.sentLog) > pe.maxLogEntries {
		if len(pe.sentLog) > 0 {
			pe.sentLog = dropRanked(pe.sentLog, &pe.sentFrom)
		} else {
			pe.enforcementLog = dropRanked(pe.enforcementLog, &pe.logFrom)
			pe.droppedLogEntries++
		}
	}
}

// logPositions[r] is a position before which a log holds no entry of logRank
// r+rankCleared; an eviction starts its search there, so that an append does
// not read the whole log.
type logPositions [5]int

// removed keeps p true after the entry at i left the log.
func (p *logPositions) removed(i int) {
	for r, from := range p {
		if from > i {
			p[r] = from - 1
		}
	}
}

// dropRanked removes from log the oldest entry of its lowest rank.
func dropRanked(log []EnforcementLogEntry, from *logPositions) []EnforcementLogEntry {
	victim := 0
	for r := range from {
		i := from[r]
		for i < len(log) && log[i].logRank() != r+rankCleared {
			i++
		}
		from[r] = i
		if i < len(log) {
			victim = i
			break
		}
	}
	// Close the gap from the shorter side.
	if victim < len(log)/2 {
		copy(log[1:victim+1], log[:victim])
		log[0] = EnforcementLogEntry{}
		log = log[1:]
	} else {
		log = slices.Delete(log, victim, victim+1)
	}
	from.removed(victim)
	return log
}

// The logRank of an entry cleared from the local view, and of a repeat.
const (
	rankCleared = -2
	rankRepeat  = -1
)

// logRank orders entries for eviction: cleared ones first, then repeats of a
// failed kill, kills last, and HIGH and CRITICAL events before those. Any user
// can raise a CRITICAL event (setuid to 0), so it ranks below a kill.
func (e *EnforcementLogEntry) logRank() int {
	switch {
	case e.cleared:
		return rankCleared
	case e.repeat:
		return rankRepeat
	case e.Action == "kill":
		return 2
	case e.Event.Severity >= SevHigh:
		return 1
	}
	return 0
}

// GetEnforcementLog returns up to limit entries (all when limit <= 0) not yet
// cleared, newest first, sent or not.
func (pe *PolicyEngine) GetEnforcementLog(limit int) []EnforcementLogEntry {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.viewLocked(limit)
}

func (pe *PolicyEngine) viewLocked(limit int) []EnforcementLogEntry {
	result := []EnforcementLogEntry{}
	// Every sent entry is older than every one still waiting: a drain takes the
	// oldest.
	for _, log := range [][]EnforcementLogEntry{pe.enforcementLog, pe.sentLog} {
		for i := len(log) - 1; i >= 0 && (limit <= 0 || len(result) < limit); i-- {
			if !log[i].cleared {
				result = append(result, log[i])
			}
		}
	}
	return result
}

// EnforcementLogSince returns what a client that has read up to cursor has not
// seen, newest first, and its next cursor: the entries added or changed since,
// not cleared, at most limit of them, the oldest changes first. Cursor 0, a new
// client, gets what GetEnforcementLog shows.
func (pe *PolicyEngine) EnforcementLogSince(cursor uint64, limit int) ([]EnforcementLogEntry, uint64) {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	if cursor == 0 {
		return pe.viewLocked(limit), pe.logRev
	}
	var result []EnforcementLogEntry
	for _, log := range [][]EnforcementLogEntry{pe.sentLog, pe.enforcementLog} {
		for i := range log {
			if log[i].rev > cursor && !log[i].cleared {
				result = append(result, log[i])
			}
		}
	}
	slices.SortFunc(result, func(a, b EnforcementLogEntry) int { return cmp.Compare(a.rev, b.rev) })
	next := pe.logRev
	if limit > 0 && len(result) > limit {
		result = result[:limit]
		next = result[limit-1].rev
	}
	slices.Reverse(result)
	return result, next
}

// DrainEnforcementLog returns up to `limit` oldest entries (FIFO) not yet
// sent, and keeps what is not cleared for the local view. Used by the push
// client so the same entries are not re-pushed (and re-inserted) on every flush
// tick. Caller pushes the returned slice; on push failure the entries are not
// sent again (server-side ON CONFLICT keeps duplicates harmless even if a
// retry path is added later).
func (pe *PolicyEngine) DrainEnforcementLog(limit int) []EnforcementLogEntry {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	n := pe.drainableLocked(time.Now())
	if n == 0 {
		return nil
	}
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]EnforcementLogEntry, limit)
	copy(out, pe.enforcementLog[:limit])
	for i := range out {
		e := &out[i]
		if !e.awaitingSince.IsZero() {
			// Sent without its outcome: it is still on its way.
			e.awaitingSince = time.Time{}
			e.Event.SignalOutcome = "requested"
		}
		if e.Action == "kill" && e.Event.SignalOutcome == "requested" {
			pe.rememberSentBeforeOutcomeLocked(*e)
		}
		if !e.cleared {
			pe.sentLog = append(pe.sentLog, *e)
		}
	}
	// Shift remaining entries to the front so future appends start fresh.
	pe.enforcementLog = append(pe.enforcementLog[:0], pe.enforcementLog[limit:]...)
	pe.logFrom = logPositions{}
	return out
}

// EnforcementLogPending reports whether an enforcement entry waits for
// DrainEnforcementLog.
func (pe *PolicyEngine) EnforcementLogPending() bool {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	return pe.drainableLocked(time.Now()) > 0
}

// killOutcomeHold is how long a userspace kill entry stays back for its
// signal outcome. The outcome normally follows within microseconds; sent
// before it, the entry would reach the control plane as a failure, followed
// by a separate deferred_outcome record.
const killOutcomeHold = 2 * time.Second

// drainableLocked is the number of leading entries that may be sent now: up
// to the first kill entry still waiting for its outcome, in log order.
func (pe *PolicyEngine) drainableLocked(now time.Time) int {
	if pe.holdReleased {
		return len(pe.enforcementLog)
	}
	for i := range pe.enforcementLog {
		if w := pe.enforcementLog[i].awaitingSince; !w.IsZero() && now.Sub(w) < killOutcomeHold {
			return i
		}
	}
	return len(pe.enforcementLog)
}

// ReleaseOutcomeHold lets every entry be sent at once, outcome or not; the
// agent calls it when it stops, before the last telemetry batch.
func (pe *PolicyEngine) ReleaseOutcomeHold() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	pe.holdReleased = true
}

// outcomeKey identifies a kill entry: the policy (0 for a correlation chain)
// and the event that triggered it.
type outcomeKey struct {
	policyID    uint32
	timestampNs int64
	pid         uint32
}

func (pe *PolicyEngine) rememberSentBeforeOutcomeLocked(e EnforcementLogEntry) {
	if pe.sentBeforeOutcome == nil {
		pe.sentBeforeOutcome = make(map[outcomeKey]EnforcementLogEntry)
	}
	k := outcomeKey{e.PolicyID, e.Event.TimestampNs, e.Event.PID}
	if _, ok := pe.sentBeforeOutcome[k]; !ok {
		pe.sentBeforeOutcomeOrder = append(pe.sentBeforeOutcomeOrder, k)
	}
	pe.sentBeforeOutcome[k] = e
	for len(pe.sentBeforeOutcomeOrder) > pe.maxLogEntries {
		delete(pe.sentBeforeOutcome, pe.sentBeforeOutcomeOrder[0])
		pe.sentBeforeOutcomeOrder = pe.sentBeforeOutcomeOrder[1:]
	}
}

// takeSentBeforeOutcomeLocked returns and forgets the sent entry of k.
func (pe *PolicyEngine) takeSentBeforeOutcomeLocked(k outcomeKey) (EnforcementLogEntry, bool) {
	e, ok := pe.sentBeforeOutcome[k]
	if !ok {
		return e, false
	}
	delete(pe.sentBeforeOutcome, k)
	for i, o := range pe.sentBeforeOutcomeOrder {
		if o == k {
			pe.sentBeforeOutcomeOrder = append(pe.sentBeforeOutcomeOrder[:i], pe.sentBeforeOutcomeOrder[i+1:]...)
			break
		}
	}
	return e, true
}

// ClearEnforcementLog empties what GetEnforcementLog shows. Entries not yet
// sent to the control plane are still sent.
func (pe *PolicyEngine) ClearEnforcementLog() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	for i := range pe.enforcementLog {
		pe.enforcementLog[i].cleared = true
	}
	pe.logFrom, pe.sentLog, pe.sentFrom = logPositions{}, nil, logPositions{}
}

// RecordCorrelationKill appends the enforcement entry of a correlation chain
// that kills evt's process (policy 0, mode correlation); the kill's outcome
// lands on it through RecordSignalOutcome(0, ...). stepDenied: BPF-LSM
// refused evt's step. The entry shows evt as critical, as the control plane
// stores the event that completes a chain.
func (pe *PolicyEngine) RecordCorrelationKill(label string, evt TraceEvent, stepDenied bool) {
	evt.Severity, evt.SeverityName = SevCritical, severityName(SevCritical)
	pe.mu.Lock()
	defer pe.mu.Unlock()
	pe.appendLogLocked(EnforcementLogEntry{
		Timestamp: pe.nextLogTimestampLocked(), PolicyName: "Correlation: " + label,
		Action: "kill", Mode: "correlation", Event: evt, awaitingSince: time.Now(), stepDenied: stepDenied,
	})
}

// RecordSparedChain appends the alert of a correlation chain that evt completed
// as the chain stood when it happened, and that has changed since.
func (pe *PolicyEngine) RecordSparedChain(label string, evt TraceEvent) {
	evt.Severity, evt.SeverityName = SevCritical, severityName(SevCritical)
	evt.Action, evt.ActionName, evt.PolicyID = ActionAlert, actionName(ActionAlert), 0
	pe.mu.Lock()
	defer pe.mu.Unlock()
	pe.appendLogLocked(EnforcementLogEntry{
		Timestamp: pe.nextLogTimestampLocked(), PolicyName: "Correlation: " + label,
		Action: "alert", Success: true, Mode: "correlation", Event: evt,
		FailureReason: "alert only, no kill: this completed the chain as it stood when it happened, and the chain has changed since",
	})
}

// errProcessExited marks a kill that found its process gone (ESRCH).
var errProcessExited = errors.New("process exited before kill")

// setOutcome fills e from a kill's result: accepted, the failure (outcome as
// given, else failed), or blocked when BPF-LSM refused the step and the
// process exited before the kill (the step did not happen, nothing was left
// to kill).
func (e *EnforcementLogEntry) setOutcome(outcome string, err error) {
	e.Success, e.FailureReason, e.Event.SignalOutcome = err == nil, "", "accepted"
	switch {
	case err == nil:
	case e.stepDenied && errors.Is(err, errProcessExited):
		e.Success, e.Event.SignalOutcome = true, "blocked"
	default:
		e.Event.SignalOutcome, e.FailureReason = outcome, err.Error()
		if outcome == "" {
			e.Event.SignalOutcome = "failed"
		}
	}
}

// RecordSignalOutcome records helper acceptance, never proof of process exit.
func (pe *PolicyEngine) RecordSignalOutcome(policyID uint32, evt TraceEvent, err error) {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	for i := len(pe.enforcementLog) - 1; i >= 0; i-- {
		e := &pe.enforcementLog[i]
		if e.PolicyID != policyID || e.Event.TimestampNs != evt.TimestampNs || e.Event.PID != evt.PID {
			continue
		}
		e.awaitingSince = time.Time{}
		e.setOutcome(evt.SignalOutcome, err)
		pe.logRev++
		e.rev = pe.logRev
		if pe.markRepeat(e); e.repeat {
			pe.logFrom[rankRepeat-rankCleared] = min(pe.logFrom[rankRepeat-rankCleared], i)
		}
		return
	}
	// The requested record may already have been drained for telemetry. Emit
	// a distinct outcome record while retaining the original event identity.
	entry := EnforcementLogEntry{Timestamp: pe.nextLogTimestampLocked(), PolicyID: policyID, Action: "kill", Mode: "deferred_outcome", Event: evt}
	sent, wasSent := pe.takeSentBeforeOutcomeLocked(outcomeKey{policyID, evt.TimestampNs, evt.PID})
	entry.stepDenied = wasSent && sent.stepDenied
	entry.setOutcome(evt.SignalOutcome, err)
	if wasSent {
		// The entry it completes: same name, also for a correlation chain
		// (policy 0) and a policy changed since.
		entry.PolicyName = sent.PolicyName
		entry.MITRETechniqueID = sent.MITRETechniqueID
		entry.MITRETechniqueName = sent.MITRETechniqueName
		entry.MITRETactic = sent.MITRETactic
		entry.Severity = sent.Severity
		entry.Tags = append([]string(nil), sent.Tags...)
	} else if p := pe.policies[policyID]; p != nil {
		entry.PolicyName = p.Name
		entry.MITRETechniqueID = p.MITRETechniqueID
		entry.MITRETechniqueName = p.MITRETechniqueName
		entry.MITRETactic = p.MITRETactic
		entry.Severity = p.Severity
		entry.Tags = append([]string(nil), p.Tags...)
	}
	pe.markRepeat(&entry)
	pe.appendLogLocked(entry)
}

func (pe *PolicyEngine) RecordSignalRequested(policyID uint32, evt TraceEvent) {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	for i := len(pe.enforcementLog) - 1; i >= 0; i-- {
		e := &pe.enforcementLog[i]
		if e.PolicyID == policyID && e.Event.TimestampNs == evt.TimestampNs && e.Event.PID == evt.PID {
			e.awaitingSince = time.Time{} // a kernel request: its outcome may take long, so it is sent as requested
			if e.Mode != "correlation" {
				e.Mode = "deferred"
			}
			e.Event.SignalOutcome = "requested"
			e.Success = false
			pe.logRev++
			e.rev = pe.logRev
			return
		}
	}
}

func (pe *PolicyEngine) RecordSignalCoalesced(policyID uint32, evt TraceEvent) {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	// Repeated events from an already-requested process are not new signal attempts.
	for i := len(pe.enforcementLog) - 1; i >= 0; i-- {
		e := pe.enforcementLog[i]
		if e.PolicyID == policyID && e.Event.TimestampNs == evt.TimestampNs && e.Event.PID == evt.PID {
			pe.enforcementLog = append(pe.enforcementLog[:i], pe.enforcementLog[i+1:]...)
			pe.logFrom.removed(i)
			return
		}
	}
}

func (pe *PolicyEngine) EnforcementDropped() uint64 {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.droppedLogEntries
}

// PostgreSQL event_time dedup uses microsecond precision. Keep distinct records
// distinct even when requested and outcome are collected in the same clock tick.
func (pe *PolicyEngine) nextLogTimestampLocked() string {
	now := time.Now().UTC().Truncate(time.Microsecond)
	if !now.After(pe.lastLogTime) {
		now = pe.lastLogTime.Add(time.Microsecond)
	}
	pe.lastLogTime = now
	return now.Format(time.RFC3339Nano)
}
