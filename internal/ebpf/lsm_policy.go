package ebpf

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// BPF-LSM denial (wafio_lsm.c). The constants and layouts must match the C.
const (
	lsmSlots   = 64
	lsmSets    = 2
	lsmPathLen = 256
	lsmNameLen = 64
	lsmPorts   = 8

	lsmHookExec       = 0
	lsmHookOpen       = 1
	lsmHookConnect    = 2
	lsmHookSend       = 3
	lsmHookModuleFile = 4
	lsmHookModuleData = 5
	lsmHookBPF        = 6
	lsmHookUnlink     = 7
	lsmHookRename     = 8
	lsmHookChmod      = 9
	lsmHookChown      = 10
	lsmHookSocket     = 11
	lsmHooks          = 12

	lsmMapEntries = 1024 // max_entries of the maps of names and paths

	lsmNeedUID  = 1 << 0
	lsmNeedIP   = 1 << 1
	lsmNeedPort = 1 << 2
	lsmFull     = 1 << 3
)

// lsmCtl is struct lsm_ctl.
type lsmCtl struct {
	Enabled  uint32
	AgentPID uint32
	Set      uint32
	Pad      uint32
	Masks    [lsmSets]lsmMasks
}

// lsmMasks is struct lsm_masks.
type lsmMasks struct {
	HookMask  [lsmHooks]uint64
	NeedName  uint64
	NeedPath  uint64
	NeedExtra uint64
}

// lsmSlot is struct lsm_slot.
type lsmSlot struct {
	PolicyID uint32
	Flags    uint32
	UID      uint32
	IP       [4]byte // network order
	Ports    [lsmPorts]uint16
}

// lsmArm is struct lsm_arm, the value of the arm maps.
type lsmArm struct {
	StartTicks uint64
	ExpiresNs  uint64
	Hooks      uint64
	Flags      uint32
	Pad        uint32
}

// lsmArmPublic is LSM_ARM_PUBLIC.
const lsmArmPublic = 2

// lsmPathKey is struct lsm_path_key, the LPM trie key.
type lsmPathKey struct {
	PrefixLen uint32
	Data      [lsmPathLen]byte
}

// lsmEventHooks: the hook that runs inside the syscall of each event a Kill
// policy can name, and the lowest severity the trace object gives that event
// (severity only rises after, in the kernel and in normalizeEventPaths). A
// policy whose minimum severity is above the floor needs the trace object's
// verdict: the kernel rule's SIGKILL is seen as pending by every hook.
// execveat shares the exec hook with execve, so only execve selects it, and an
// execve policy also denies execveat (fexecve, systemd starting a service):
// the trace would not kill those, the denial closes that way around.
var lsmEventHooks = map[string]struct {
	hook  int
	floor uint32
}{
	"execve":       {lsmHookExec, SevInfo},
	"openat":       {lsmHookOpen, SevInfo},
	"connect":      {lsmHookConnect, SevInfo},
	"sendto":       {lsmHookSend, SevInfo},
	"finit_module": {lsmHookModuleFile, SevCritical},
	"init_module":  {lsmHookModuleData, SevCritical},
	"bpf":          {lsmHookBPF, SevInfo},
	"unlink":       {lsmHookUnlink, SevLow},
	"rename":       {lsmHookRename, SevLow},
	"chmod":        {lsmHookChmod, SevLow},
	"chown":        {lsmHookChown, SevLow},
	"socket":       {lsmHookSocket, SevInfo},
}

// lsmPathHooks are the hooks of the events that carry a filename.
const lsmPathHooks = 1<<lsmHookExec | 1<<lsmHookOpen | 1<<lsmHookUnlink | 1<<lsmHookRename | 1<<lsmHookChmod | 1<<lsmHookChown

// lsmTables is what the agent writes to the LSM maps for a policy set.
type lsmTables struct {
	Enabled bool // an enabled Kill policy exists: pending-SIGKILL denial is on
	Ctl     lsmMasks
	Slots   [lsmSlots]lsmSlot
	Names   map[[lsmNameLen]byte]uint64
	Paths   map[string]uint64 // prefix -> slots of every prefix it starts with
	// Policies: the Kill policies compiled into slots, in slot order.
	Policies []uint32
}

// compileLSMTables turns the enabled Kill policies into LSM tables. A policy
// gets a slot only for the hooks where a match is certain to be a match of
// matchPolicy on the same operation; the rest of it is left to the kill. The
// differences are on purpose and only ever deny an operation of the same kind
// by the same process: paths are the kernel's resolved paths (a symlink, a
// relative path through the CWD of another directory), an exec of a script
// also checks its interpreter, a sendto policy also covers sendmsg with a
// destination, an openat policy also covers truncate() and mknod() and the
// creation by O_CREAT, an unlink policy also covers rmdir(), a rename policy
// also checks the new name and, with full coverage, the names of link() and
// symlink(), chmod and chown policies also cover fchmod() and fchown().
func compileLSMTables(policies map[uint32]*EnforcementPolicy) lsmTables {
	t := lsmTables{Names: map[[lsmNameLen]byte]uint64{}, Paths: map[string]uint64{}}
	ids := make([]uint32, 0, len(policies))
	for id, p := range policies {
		if p.Enabled && ParseActionName(p.Action) == ActionKill {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	t.Enabled = len(ids) > 0
	for _, id := range ids {
		if len(t.Policies) == lsmSlots {
			break // shortcut: 64 slots; more Kill policies keep the kill only
		}
		slot := len(t.Policies)
		if lsmCompilePolicy(&t, slot, policies[id]) {
			t.Policies = append(t.Policies, id)
		}
	}
	// The LPM trie returns only the longest prefix: give it the slots of every
	// shorter prefix too.
	for p := range t.Paths {
		for q, m := range t.Paths {
			if len(q) < len(p) && strings.HasPrefix(p, q) {
				t.Paths[p] |= m
			}
		}
	}
	return t
}

// lsmCompilePolicy fills slot for p and reports whether p got any hook.
func lsmCompilePolicy(t *lsmTables, slot int, p *EnforcementPolicy) bool {
	bit := uint64(1) << slot
	minSev := ParseSeverityName(p.MinSeverity)
	var hooks uint64
	for name, h := range lsmEventHooks {
		if h.floor >= minSev && (len(p.EventTypes) == 0 || slices.ContainsFunc(p.EventTypes, func(s string) bool { return strings.EqualFold(s, name) })) {
			hooks |= 1 << h.hook
		}
	}
	s := lsmSlot{PolicyID: p.ID}

	var names [][lsmNameLen]byte
	if p.MatchComm != "" {
		exact := effectiveCommMatchMode(p.MatchCommMode) == CommMatchExact
		for _, term := range matchTerms(p.MatchComm) {
			if len(term) < lsmNameLen {
				names = append(names, lsmName(term))
			}
			// matchPolicy's exact rule; a cut inside a UTF-8 character never
			// matches there (strings.ToLower turns it into U+FFFD).
			if cut := truncateComm(term); exact && len(term) > taskCommLen-1 && utf8.ValidString(cut) {
				names = append(names, lsmName(cut))
			}
		}
		if len(names) == 0 {
			return false
		}
	}

	var paths []string
	if p.MatchFilename != "" {
		// Only an absolute term is a prefix of the resolved path; the others
		// stay with the kill.
		for _, term := range strings.Split(p.MatchFilename, ",") {
			if term = strings.TrimSpace(term); strings.HasPrefix(term, "/") && len(term) < lsmPathLen {
				paths = append(paths, term)
			}
		}
		if len(paths) == 0 {
			return false
		}
		hooks &= lsmPathHooks // only file events carry a filename
	}

	if p.MatchUID != nil {
		s.Flags |= lsmNeedUID
		s.UID = *p.MatchUID
	}
	if strings.TrimSpace(p.MatchDestIP) != "" {
		ip, ok := policyDestIP(p.MatchDestIP)
		if !ok || !ip.Is4() {
			return false
		}
		s.Flags |= lsmNeedIP
		s.IP = ip.As4()
		hooks &= 1<<lsmHookConnect | 1<<lsmHookSend // only they carry a destination
	}
	if p.MatchDestPort != "" {
		n := 0
		for _, term := range strings.Split(p.MatchDestPort, ",") {
			port, err := strconv.ParseUint(strings.TrimSpace(term), 10, 16)
			if err != nil || port == 0 {
				continue // matchPolicy skips a term that does not parse
			}
			if n == lsmPorts {
				return false
			}
			s.Ports[n] = uint16(port)
			n++
		}
		if n == 0 {
			return false
		}
		s.Flags |= lsmNeedPort
		hooks &= 1<<lsmHookConnect | 1<<lsmHookSend
	}
	if hooks == 0 {
		return false
	}
	newNames, newPaths := 0, 0
	for _, n := range names {
		if _, ok := t.Names[n]; !ok {
			newNames++
		}
	}
	for _, p := range paths {
		if _, ok := t.Paths[p]; !ok {
			newPaths++
		}
	}
	if len(t.Names)+newNames > lsmMapEntries || len(t.Paths)+newPaths > lsmMapEntries {
		return false // the maps are full: this policy keeps the kill only
	}

	t.Slots[slot] = s
	for h := 0; h < lsmHooks; h++ {
		if hooks&(1<<h) != 0 {
			t.Ctl.HookMask[h] |= bit
		}
	}
	if len(names) > 0 {
		t.Ctl.NeedName |= bit
		for _, n := range names {
			t.Names[n] |= bit
		}
	}
	if len(paths) > 0 {
		t.Ctl.NeedPath |= bit
		for _, path := range paths {
			t.Paths[path] |= bit
		}
	}
	if s.Flags != 0 {
		t.Ctl.NeedExtra |= bit
	}
	if fullCoverage(p) {
		t.Slots[slot].Flags |= lsmFull
	}
	return true
}

// lsmName is a lower-cased name as the kernel looks it up: NUL padded.
func lsmName(term string) [lsmNameLen]byte {
	var k [lsmNameLen]byte
	copy(k[:lsmNameLen-1], term)
	return k
}

// lsmPathKeyOf is the LPM key of a path prefix.
func lsmPathKeyOf(prefix string) lsmPathKey {
	k := lsmPathKey{PrefixLen: u32FromInt(len(prefix) * 8)}
	copy(k.Data[:], prefix)
	return k
}
