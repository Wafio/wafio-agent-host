//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"io/fs"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
)

const (
	// agentUIDsEveryTicks: the user of the WAF agent is read on every 60th tick of
	// the metrics poller (once a minute at the default poll interval).
	agentUIDsEveryTicks = 60

	wafAgentUnit = "wafio-waf-agent.service"
	// wafAgentUser counts until the service was seen running.
	wafAgentUser = "wafio"
	// maxAgentUIDs is half of wafio_agent_uids: new users fit beside the old ones.
	maxAgentUIDs = 8
	// cpEgressAgents is CP_EGRESS_AGENTS, in bits 16-23 of PortPolicyConfig.Pad.
	cpEgressAgents = 1
)

// refreshAgentUIDs tells the TC program which users the agents run as: root and
// those of the WAF agent's service, by the processes that systemd keeps in its
// cgroup. While they cannot be read, the last ones stay.
func (m *Manager) refreshAgentUIDs(procRoot string) {
	if m.agentUIDsMap == nil {
		return
	}
	uids, err := serviceUIDs(procRoot, wafAgentUnit)
	if len(uids) > 0 {
		m.agentUIDs = uids
	} else if m.agentUIDs == nil {
		m.agentUIDs = userUID(wafAgentUser)
	}
	if err == nil {
		m.agentUIDsLost = false
	} else if !m.agentUIDsLost && m.controlPlaneForAgents() {
		m.agentUIDsLost = true
		m.log.Printf("the user of %s cannot be read (%v): root and the users %v still reach the control plane", wafAgentUnit, err, m.agentUIDs)
	}
	if err := m.writeAgentUIDs(); err != nil {
		m.log.Printf("WARN: users that may reach the control plane: %v", err)
	}
}

// controlPlaneForAgents reports whether the policy in force keeps other processes
// from the pass to the control plane.
func (m *Manager) controlPlaneForAgents() bool {
	var cfg PortPolicyConfig
	return m.portPolicyCfgMap != nil && m.portPolicyCfgMap.Lookup(uint32(0), &cfg) == nil && cfg.Pad>>16&0xff == cpEgressAgents
}

// writeAgentUIDs adds first and removes then, so an agent's user that stays is
// never missing. Root is always there.
func (m *Manager) writeAgentUIDs() error {
	want := append([]uint32{0}, m.agentUIDs...)
	want = want[:min(len(want), maxAgentUIDs)]
	var stale []uint32
	var uid, val uint32
	iter := m.agentUIDsMap.Iterate()
	for iter.Next(&uid, &val) {
		if !slices.Contains(want, uid) {
			stale = append(stale, uid)
		}
	}
	err := iter.Err()
	for _, uid := range want {
		err = errors.Join(err, m.agentUIDsMap.Put(uid, uint32(1)))
	}
	for _, uid := range stale {
		if e := m.agentUIDsMap.Delete(uid); e != nil && !errors.Is(e, ebpf.ErrKeyNotExist) {
			err = errors.Join(err, e)
		}
	}
	return err
}

// serviceUIDs returns the users other than root of the processes in the cgroup of
// a system service, where only root can put one. A service that starts has only
// root's at first; one without a process is an error.
func serviceUIDs(procRoot, unit string) ([]uint32, error) {
	for _, root := range hostCgroupRoots {
		data, err := ReadProcessFile(filepath.Join(procRoot, "1", "root", root, "system.slice", unit, "cgroup.procs"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var uids []uint32
		running := false
		for _, pid := range strings.Fields(string(data)) {
			uid, err := socketUID(filepath.Join(procRoot, pid, "status"))
			if errors.Is(err, fs.ErrNotExist) {
				continue // ended meanwhile
			}
			if err != nil {
				return nil, err
			}
			running = true
			if uid != 0 && !slices.Contains(uids, uid) {
				uids = append(uids, uid)
			}
		}
		if running {
			return uids, nil
		}
		break
	}
	return nil, errors.New("the service is not running")
}

// socketUID reads the user that owns the sockets a process opens, its file system
// user, from /proc/<pid>/status.
func socketUID(path string) (uint32, error) {
	data, err := ReadProcessFile(path)
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(data)) {
		if ids, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(ids); len(f) == 4 {
				uid, err := strconv.ParseUint(f[3], 10, 32)
				return uint32(uid), err
			}
		}
	}
	return 0, fmt.Errorf("%s has no user", path)
}

func userUID(name string) []uint32 {
	u, err := user.Lookup(name)
	if err != nil {
		return nil
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil
	}
	return []uint32{uint32(uid)}
}
