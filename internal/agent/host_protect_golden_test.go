package agent

import (
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

// protectFlags are the protected-process flags given on the command line; null: not given.
type protectFlags struct {
	Names           []string `json:"names"`
	ExePaths        []string `json:"exe_paths"`
	ReplaceDefaults *bool    `json:"replace_defaults"`
}

type protectInput struct {
	Flags protectFlags      `json:"flags"`
	Env   map[string]string `json:"env"`
}

type protectExpected struct {
	Names           []string `json:"names"`
	ExePaths        []string `json:"exe_paths"`
	ReplaceDefaults bool     `json:"replace_defaults"`
}

type protectError struct {
	Error string `json:"error"`
}

func runProtectSettings(name string, in protectInput) golden.Case {
	cfg := HostConfig{ProtectedProcessNames: in.Flags.Names, ProtectedExePaths: in.Flags.ExePaths}
	if in.Flags.ReplaceDefaults != nil {
		cfg.ProtectedReplaceDefaults = *in.Flags.ReplaceDefaults
	}
	set := ProtectedFlagsSet{Names: in.Flags.Names != nil, ExePaths: in.Flags.ExePaths != nil,
		ReplaceDefaults: in.Flags.ReplaceDefaults != nil}
	if err := cfg.LoadProtectedProcesses(func(key string) string { return in.Env[key] }, set); err != nil {
		return golden.Case{Name: name, Input: in, Expected: protectError{err.Error()}}
	}
	return golden.Case{Name: name, Input: in, Expected: protectExpected{
		append([]string{}, cfg.ProtectedProcessNames...), append([]string{}, cfg.ProtectedExePaths...),
		cfg.ProtectedReplaceDefaults}}
}

func TestGoldenProtectSettings(t *testing.T) {
	env := func(names, paths, replace string) map[string]string {
		out := map[string]string{}
		for key, v := range map[string]string{EnvProtectedProcesses: names, EnvProtectedExePaths: paths,
			EnvProtectedReplaceDefaults: replace} {
			if v != "" {
				out[key] = v
			}
		}
		return out
	}
	list := func(s ...string) []string { return s }
	yes, no := true, false
	none := protectFlags{}
	inputs := []struct {
		name  string
		flags protectFlags
		env   map[string]string
	}{
		{"nothing set", none, env("", "", "")},
		{"environment lists", none, env(" a , b ", "/opt/x,/opt/y", "")},
		{"blank environment is ignored", none, env("   ", " ", " ")},
		{"flags win over the environment", protectFlags{list("flag"), list("/opt/flag"), &no},
			env("env", "/opt/env", "true")},
		{"flag items are trimmed", protectFlags{Names: list("a", " b")}, env("", "", "")},
		{"an empty flag list hides the environment", protectFlags{Names: []string{}}, env("env", "", "")},
		{"each setting falls back on its own", protectFlags{Names: list("flag")}, env("env", "/opt/env", "")},
		{"replace from the environment", none, env("a", "", "true")},
		{"replace as a digit", none, env("a", "", " 1 ")},
		{"replace in upper case", none, env("", "/opt/x", "TRUE")},
		{"replace false", none, env("a", "", "f")},
		{"replace from the flag", protectFlags{Names: list("a"), ReplaceDefaults: &yes}, env("", "", "")},
		{"replace is not a boolean", none, env("a", "", "yes")},
		{"replace with nothing", none, env("", "", "true")},
		{"empty item", none, env("a,,b", "", "")},
		{"trailing comma", none, env("a,", "", "")},
		{"path as a name", none, env("/usr/bin/x", "", "")},
		{"relative path", none, env("", "bin/x", "")},
		{"every refused entry is reported", none, env("..", "/opt/../x", "")},
		{"empty flag item", protectFlags{Names: list("a", "")}, env("", "", "")},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		cases = append(cases, runProtectSettings(c.name, protectInput{c.flags, c.env}))
	}
	golden.Check(t, "protect", "settings", cases)
}
