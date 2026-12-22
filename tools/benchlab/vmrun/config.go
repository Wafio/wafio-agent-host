package main

import (
	"flag"
	"slices"
	"strings"
	"time"
)

// config is what run.sh hands the in-VM runner.
type config struct {
	Bin       string // directory with the agent and the lab tools
	Obj       string // directory with the BPF objects
	Agent     string // the agent's file name in Bin
	Work      string // scratch directory
	CPUQuota  int    // percent of one CPU, as the unit's CPUQuota
	MemHighMB int
	MemMaxMB  int
	VCPUs     int
	CPFilter  string // forward filter of the fake control plane: builtin or empty
	Quick     bool
	Phases    string // comma list of phases to run; empty is all

	Idle, Steady, Burst, StepEach time.Duration
	KillN, BlockN                 int
	PacketSecs                    time.Duration
}

func parseConfig(args []string) (config, error) {
	var c config
	fs := flag.NewFlagSet("vmrun", flag.ContinueOnError)
	fs.StringVar(&c.Bin, "bin", "/bench", "directory with the agent and the lab tools")
	fs.StringVar(&c.Obj, "obj", "/bench/ebpf", "directory with the BPF objects")
	fs.StringVar(&c.Agent, "agent", "wafio-host-agent", "agent file name in --bin")
	fs.StringVar(&c.Work, "work", "/tmp/bench", "scratch directory")
	fs.IntVar(&c.CPUQuota, "cpu-quota", 40, "agent CPU limit in percent of one CPU")
	fs.IntVar(&c.MemHighMB, "memory-high", 600, "agent memory.high in MB")
	fs.IntVar(&c.MemMaxMB, "memory-max", 900, "agent memory.max in MB")
	fs.IntVar(&c.VCPUs, "vcpus", 1, "vCPUs of this VM, for the record")
	fs.StringVar(&c.CPFilter, "cp-filter", "builtin", "trace forward filter the fake control plane sends: builtin (what a new host gets) or empty")
	fs.BoolVar(&c.Quick, "quick", false, "short phases, for a check that the lab works")
	fs.StringVar(&c.Phases, "phases", "", "comma list: startup,idle,steady,burst,step,kill,packets,block")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	c.Idle, c.Steady, c.Burst, c.StepEach = 60*time.Second, 30*time.Second, 10*time.Second, 6*time.Second
	c.KillN, c.BlockN, c.PacketSecs = 60, 20, 20*time.Second
	if c.Quick {
		c.Idle, c.Steady, c.Burst, c.StepEach = 8*time.Second, 6*time.Second, 4*time.Second, 3*time.Second
		c.KillN, c.BlockN, c.PacketSecs = 8, 4, 5*time.Second
	}
	return c, nil
}

// wants reports whether a phase runs.
func (c config) wants(phase string) bool {
	if c.Phases == "" {
		return true
	}
	return slices.Contains(strings.Split(c.Phases, ","), phase)
}
