//go:build linux

package ebpf

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// procTree is a /proc with a systemd unit, whose processes it maps to the four
// IDs of their Uid line; nil removes the unit.
func procTree(t *testing.T, root, hierarchy, unit string, procs map[int]string) {
	t.Helper()
	dir := filepath.Join(root, "1/root", hierarchy, "system.slice", unit)
	if procs == nil {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		return
	}
	var pids strings.Builder
	for _, pid := range slices.Sorted(maps.Keys(procs)) {
		fmt.Fprintln(&pids, pid)
		if ids := procs[pid]; ids != "" {
			writeTree(t, filepath.Join(root, fmt.Sprint(pid), "status"), "Name:\tx\nUid:\t"+ids+"\nGid:\t7\t7\t7\t7\n")
		}
	}
	writeTree(t, filepath.Join(dir, "cgroup.procs"), pids.String())
}

func writeTree(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestServiceUIDs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		procs map[int]string // "" for one that has ended
		want  []uint32
		fails string
	}{
		{"one user", map[int]string{10: "990\t990\t990\t990", 11: "990\t990\t990\t990"}, []uint32{990}, ""},
		{"the user of the sockets", map[int]string{12: "0\t0\t0\t990", 13: "991\t991\t991\t991"}, []uint32{990, 991}, ""},
		{"starting as root", map[int]string{14: "0\t0\t0\t0"}, nil, ""},
		{"root beside the user", map[int]string{14: "0\t0\t0\t0", 19: "990\t990\t990\t990"}, []uint32{990}, ""},
		{"one ended", map[int]string{15: "", 16: "990\t990\t990\t990"}, []uint32{990}, ""},
		{"all ended", map[int]string{17: ""}, nil, "not running"},
		{"no process", map[int]string{}, nil, "not running"},
		{"no unit", nil, nil, "not running"},
		{"unreadable", map[int]string{18: "990"}, nil, "has no user"},
	} {
		for _, hierarchy := range hostCgroupRoots {
			root := t.TempDir()
			procTree(t, root, hierarchy, "a.service", tc.procs)
			got, err := serviceUIDs(root, "a.service")
			if !slices.Equal(got, tc.want) || (err == nil) != (tc.fails == "") || err != nil && !strings.Contains(err.Error(), tc.fails) {
				t.Errorf("%s in %s: %v, %v", tc.name, hierarchy, got, err)
			}
		}
	}
}

// The program always finds root and the last user of the service, also while the
// service cannot be read, which is logged once.
func TestKernelAgentUIDsStay(t *testing.T) {
	xdp, tc := packetPair(t)
	var logs strings.Builder
	m := flowPolicyManager(t, xdp, tc)
	m.log.SetOutput(&logs)
	m.agentUIDsMap = tc.Maps[mapAgentUIDs]
	root := t.TempDir()
	step := func(what string, procs map[int]string, logged int, want ...uint32) {
		t.Helper()
		procTree(t, root, "sys/fs/cgroup", wafAgentUnit, procs)
		m.refreshAgentUIDs(root)
		got := map[uint32]bool{}
		var uid, val uint32
		for iter := m.agentUIDsMap.Iterate(); iter.Next(&uid, &val); {
			got[uid] = true
		}
		if n := strings.Count(logs.String(), "cannot be read"); n != logged {
			t.Errorf("%s: logged %d times, want %d: %q", what, n, logged, logs.String())
		}
		if len(got) != len(want) || slices.ContainsFunc(want, func(u uint32) bool { return !got[u] }) {
			t.Errorf("%s: users %v, want %v", what, slices.Sorted(maps.Keys(got)), want)
		}
	}
	step("running, any process may", map[int]string{10: "990\t990\t990\t990"}, 0, 0, 990)
	step("stopped, any process may", nil, 0, 0, 990)
	putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Pad: 2 | cpEgressAgents<<16})
	step("stopped", nil, 1, 0, 990)
	step("still stopped", map[int]string{}, 1, 0, 990)
	step("running as another user", map[int]string{11: "991\t991\t991\t991"}, 1, 0, 991)
	step("starting", map[int]string{12: "0\t0\t0\t0"}, 1, 0, 991)
	step("stopped again", nil, 2, 0, 991)
	many := map[int]string{}
	for i := range 40 {
		many[100+i] = strings.Repeat(fmt.Sprintf("%d\t", 2000+i), 4)
	}
	want := []uint32{0}
	for i := range uint32(maxAgentUIDs - 1) {
		want = append(want, 2000+i)
	}
	step("more users than entries", many, 2, want...)
}

// The host's root keeps the pass to the control plane when it is for the agents
// only, and a packet that opens no connection needs no user.
func TestKernelControlPlaneForAgents(t *testing.T) {
	_, c := packetPair(t)
	putPacketMap(t, c, mapConfig, uint32(0), GlobalConfig{Enabled: 1})
	putPacketMap(t, c, mapCPEndpoints, CPEndpointKeyFrom(netip.MustParseAddrPort(remote+":9090")), uint32(1))
	for _, mode := range []uint32{0, cpEgressAgents, 2} {
		putPacketMap(t, c, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultEgress: 1, Pad: mode << 16})
		for _, flags := range []byte{0x02, 0x10, 0x18, 0x11, 0x04} {
			if got := runTC(t, c, tcp4(local, remote, 41000, 9090, flags)); got != tcOK {
				t.Errorf("mode %d, flags %#x of root: verdict %d", mode, flags, got)
			}
		}
		if got := runTC(t, c, tcp4(local, remote, 41001, 9091, 0x02)); got != tcShot {
			t.Errorf("mode %d, another port: verdict %d", mode, got)
		}
	}
}
