package ebpf

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func lsmKill(id uint32, p EnforcementPolicy) *EnforcementPolicy {
	p.ID, p.Enabled = id, true
	if p.Action == "" {
		p.Action = "kill"
	}
	return &p
}

func TestCompileLSMTables(t *testing.T) {
	uid := uint32(1000)
	tbl := compileLSMTables(map[uint32]*EnforcementPolicy{
		1: lsmKill(1, EnforcementPolicy{EventTypes: []string{"execve"}, MatchComm: "NC, ncat"}),
		2: lsmKill(2, EnforcementPolicy{MatchFilename: "/etc/, shadow"}),
		3: lsmKill(3, EnforcementPolicy{EventTypes: []string{"openat"}, MatchFilename: "/etc/shadow", MatchUID: &uid}),
		4: lsmKill(4, EnforcementPolicy{EventTypes: []string{"connect", "sendto"}, MatchDestIP: "::ffff:10.0.0.9", MatchDestPort: "4444, x, 1337"}),
		5: lsmKill(5, EnforcementPolicy{EventTypes: []string{"openat"}, MinSeverity: "high", MatchComm: "cat"}),
		6: lsmKill(6, EnforcementPolicy{EventTypes: []string{"init_module", "finit_module", "bpf"}, MinSeverity: "high"}),
		7: lsmKill(7, EnforcementPolicy{Action: "alert", MatchComm: "nc"}),
		8: {ID: 8, Action: "kill", MatchComm: "nc"}, // disabled
		9: lsmKill(9, EnforcementPolicy{EventTypes: []string{"execveat"}, MatchComm: "nc"}),
	})
	if !tbl.Enabled {
		t.Fatal("Enabled = false with enabled Kill policies")
	}
	if want := []uint32{1, 2, 3, 4, 6}; !slices.Equal(tbl.Policies, want) {
		t.Fatalf("Policies = %v, want %v", tbl.Policies, want)
	}
	// Slots follow Policies: 1→0, 2→1, 3→2, 4→3, 6→4.
	bit := func(slot int) uint64 { return 1 << slot }
	hooks := func(slot int) (out []int) {
		for h := 0; h < lsmHooks; h++ {
			if tbl.Ctl.HookMask[h]&bit(slot) != 0 {
				out = append(out, h)
			}
		}
		return out
	}
	for slot, want := range map[int][]int{
		0: {lsmHookExec},
		1: {lsmHookExec, lsmHookOpen, lsmHookUnlink, lsmHookRename, lsmHookChmod, lsmHookChown},
		2: {lsmHookOpen},
		3: {lsmHookConnect, lsmHookSend},
		4: {lsmHookModuleFile, lsmHookModuleData},
	} {
		if got := hooks(slot); !slices.Equal(got, want) {
			t.Errorf("slot %d hooks = %v, want %v", slot, got, want)
		}
	}
	if tbl.Names[lsmName("nc")] != bit(0) || tbl.Names[lsmName("ncat")] != bit(0) || len(tbl.Names) != 2 {
		t.Errorf("Names = %v", tbl.Names)
	}
	if tbl.Ctl.NeedName != bit(0) || tbl.Ctl.NeedPath != bit(1)|bit(2) || tbl.Ctl.NeedExtra != bit(2)|bit(3) {
		t.Errorf("need masks name=%b path=%b extra=%b", tbl.Ctl.NeedName, tbl.Ctl.NeedPath, tbl.Ctl.NeedExtra)
	}
	// "shadow" is not absolute and stays with the kill; /etc/shadow carries /etc/.
	if len(tbl.Paths) != 2 || tbl.Paths["/etc/"] != bit(1) || tbl.Paths["/etc/shadow"] != bit(1)|bit(2) {
		t.Errorf("Paths = %v", tbl.Paths)
	}
	if s := tbl.Slots[2]; s.PolicyID != 3 || s.Flags != lsmNeedUID || s.UID != 1000 {
		t.Errorf("slot 2 = %+v", s)
	}
	if s := tbl.Slots[3]; s.Flags != lsmNeedIP|lsmNeedPort || s.IP != [4]byte{10, 0, 0, 9} || s.Ports != [lsmPorts]uint16{4444, 1337} {
		t.Errorf("slot 3 = %+v", s)
	}
}

// The coverage is a flag of the slot and adds no condition to check.
func TestCompileLSMTablesCoverage(t *testing.T) {
	uid := uint32(1000)
	tbl := compileLSMTables(map[uint32]*EnforcementPolicy{
		1: lsmKill(1, EnforcementPolicy{EventTypes: []string{"rename"}, MatchFilename: "/etc/", EnforcementCoverage: "full"}),
		2: lsmKill(2, EnforcementPolicy{EventTypes: []string{"rename"}, MatchFilename: "/etc/", MatchUID: &uid, EnforcementCoverage: "full"}),
		3: lsmKill(3, EnforcementPolicy{EventTypes: []string{"rename"}, MatchFilename: "/etc/", EnforcementCoverage: "standard"}),
	})
	if got := [3]uint32{tbl.Slots[0].Flags, tbl.Slots[1].Flags, tbl.Slots[2].Flags}; got != [3]uint32{lsmFull, lsmFull | lsmNeedUID, 0} {
		t.Errorf("flags = %v", got)
	}
	if tbl.Ctl.NeedExtra != 1<<1 || tbl.Ctl.HookMask[lsmHookRename] != 7 {
		t.Errorf("need extra %b, rename %b", tbl.Ctl.NeedExtra, tbl.Ctl.HookMask[lsmHookRename])
	}
}

func TestCompileLSMTablesRefuses(t *testing.T) {
	for name, p := range map[string]EnforcementPolicy{
		"ipv6 destination":     {MatchDestIP: "2001:db8::1"},
		"more than 8 ports":    {MatchDestPort: "1,2,3,4,5,6,7,8,9"},
		"no valid port":        {MatchDestPort: "x"},
		"relative path only":   {MatchFilename: "shadow"},
		"path and destination": {MatchFilename: "/tmp/", MatchDestIP: "10.0.0.1"},
		"severity over floor":  {EventTypes: []string{"execve", "openat"}, MinSeverity: "low"},
	} {
		tbl := compileLSMTables(map[uint32]*EnforcementPolicy{1: lsmKill(1, p)})
		if len(tbl.Policies) != 0 || !tbl.Enabled {
			t.Errorf("%s: Policies = %v, Enabled = %t", name, tbl.Policies, tbl.Enabled)
		}
	}
	if tbl := compileLSMTables(nil); tbl.Enabled {
		t.Error("Enabled with no policy")
	}
}

// An exact term longer than a comm also names the truncated process name, as
// matchPolicy does; word and substring terms do not.
func TestCompileLSMTablesLongCommTerm(t *testing.T) {
	long := "systemd-resolved-helper"
	exact := compileLSMTables(map[uint32]*EnforcementPolicy{1: lsmKill(1, EnforcementPolicy{MatchComm: long, MatchCommMode: CommMatchExact})})
	if exact.Names[lsmName(long)] == 0 || exact.Names[lsmName(truncateComm(long))] == 0 {
		t.Errorf("exact: Names = %v", exact.Names)
	}
	word := compileLSMTables(map[uint32]*EnforcementPolicy{1: lsmKill(1, EnforcementPolicy{MatchComm: long, MatchCommMode: CommMatchWord})})
	if len(word.Names) != 1 || word.Names[lsmName(long)] == 0 {
		t.Errorf("word: Names = %v", word.Names)
	}
}

// A cut that splits a UTF-8 character is not added: matchPolicy never matches it.
func TestCompileLSMTablesCutInsideCharacter(t *testing.T) {
	term := "abcdefghijklmn\u00e9x" // é is bytes 14 and 15: the 15-byte cut splits it
	tbl := compileLSMTables(map[uint32]*EnforcementPolicy{1: lsmKill(1, EnforcementPolicy{MatchComm: term, MatchCommMode: CommMatchExact})})
	if len(tbl.Names) != 1 || tbl.Names[lsmName(term)] == 0 {
		t.Errorf("Names = %v", tbl.Names)
	}
}

// A policy that would overflow the names map keeps the kill only; the ones
// before it stay.
func TestCompileLSMTablesMapBudget(t *testing.T) {
	var terms []string
	for i := range lsmMapEntries - 1 {
		terms = append(terms, fmt.Sprintf("p%d", i))
	}
	tbl := compileLSMTables(map[uint32]*EnforcementPolicy{
		1: lsmKill(1, EnforcementPolicy{EventTypes: []string{"bpf"}, MatchComm: strings.Join(terms, ",")}),
		2: lsmKill(2, EnforcementPolicy{EventTypes: []string{"bpf"}, MatchComm: "x1,x2"}),
		3: lsmKill(3, EnforcementPolicy{EventTypes: []string{"bpf"}, MatchComm: "p1"}),
	})
	if !slices.Equal(tbl.Policies, []uint32{1, 3}) || len(tbl.Names) != lsmMapEntries-1 {
		t.Errorf("Policies = %v, %d names", tbl.Policies, len(tbl.Names))
	}
}

func TestCompileLSMTablesSlotLimit(t *testing.T) {
	ps := map[uint32]*EnforcementPolicy{}
	for id := uint32(1); id <= lsmSlots+5; id++ {
		ps[id] = lsmKill(id, EnforcementPolicy{EventTypes: []string{"bpf"}, MatchComm: "x"})
	}
	if tbl := compileLSMTables(ps); len(tbl.Policies) != lsmSlots || tbl.Policies[lsmSlots-1] != lsmSlots {
		t.Errorf("Policies = %d, last %d", len(tbl.Policies), tbl.Policies[len(tbl.Policies)-1])
	}
}

func TestDecideLSM(t *testing.T) {
	if p := decideLSM("lockdown,capability,landlock,yama,apparmor", nil); p.Attach || p.State != LSMStateKernelLacksBPF || p.Note == "" {
		t.Errorf("no bpf: %+v", p)
	}
	if p := decideLSM("lockdown,capability,bpf\n", nil); !p.Attach || p.State != LSMStateActive {
		t.Errorf("bpf: %+v", p)
	}
	if p := decideLSM("", errors.New("no securityfs")); !p.Attach || p.State != LSMStateUnverified {
		t.Errorf("unreadable: %+v", p)
	}
}

// unlink, rename, chmod and chown start at LOW; socket carries no filename.
func TestCompileLSMTablesFileAndSocketEvents(t *testing.T) {
	tbl := compileLSMTables(map[uint32]*EnforcementPolicy{
		1: lsmKill(1, EnforcementPolicy{EventTypes: []string{"unlink", "rename"}, MinSeverity: "low", MatchFilename: "/etc/"}),
		2: lsmKill(2, EnforcementPolicy{EventTypes: []string{"chmod"}, MinSeverity: "medium", MatchFilename: "/etc/"}),
		3: lsmKill(3, EnforcementPolicy{EventTypes: []string{"socket"}, MatchComm: "nc"}),
		4: lsmKill(4, EnforcementPolicy{EventTypes: []string{"socket"}, MatchFilename: "/etc/"}),
	})
	if !slices.Equal(tbl.Policies, []uint32{1, 3}) {
		t.Fatalf("Policies = %v", tbl.Policies)
	}
	if tbl.Ctl.HookMask[lsmHookUnlink] != 1 || tbl.Ctl.HookMask[lsmHookRename] != 1 || tbl.Ctl.HookMask[lsmHookChmod] != 0 ||
		tbl.Ctl.HookMask[lsmHookSocket] != 2 || tbl.Ctl.HookMask[lsmHookOpen] != 0 {
		t.Errorf("hook masks %v", tbl.Ctl.HookMask)
	}
}
