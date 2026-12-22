package ebpf

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type mapSizingInput struct {
	Setting    string            `json:"setting"`
	CPUs       int               `json:"cpus"`
	Meminfo    string            `json:"meminfo"`     // "": no /proc/meminfo
	SelfCgroup string            `json:"self_cgroup"` // "": no /proc/self/cgroup
	MemoryMax  map[string]string `json:"memory_max"`  // cgroup directory under /sys/fs/cgroup -> memory.max
}

type mapSizingExpected struct {
	Scale          float64           `json:"scale"`
	Source         string            `json:"source"`
	MemoryBytes    uint64            `json:"memory_bytes"`
	MemorySource   string            `json:"memory_source"`
	CPUs           int               `json:"cpus"`
	Entries        map[string]uint32 `json:"entries"`
	EstimatedBytes uint64            `json:"estimated_bytes"`
	Warning        string            `json:"warning"`
	LogLine        string            `json:"log_line"`
}

type goldenError struct {
	Error string `json:"error"`
}

func meminfoKB(kb uint64) string {
	return fmt.Sprintf("MemTotal:       %d kB\nMemFree:          100000 kB\n", kb)
}

// hostOnly is an input without a cgroup limit.
func hostOnly(setting string, cpus int, kb uint64) mapSizingInput {
	return mapSizingInput{Setting: setting, CPUs: cpus, Meminfo: meminfoKB(kb)}
}

// inUnit is an automatic sizing of a 2 GiB host in a service cgroup.
func inUnit(self string, memoryMax map[string]string) mapSizingInput {
	return mapSizingInput{Setting: "auto", CPUs: 2, Meminfo: meminfoKB(2097152), SelfCgroup: self, MemoryMax: memoryMax}
}

const gibKB = 1 << 20

type mapSizingCase struct {
	name string
	in   mapSizingInput
}

func scaleCases() []mapSizingCase {
	out := []mapSizingCase{
		{"16 GiB host keeps the declared sizes", hostOnly("auto", 8, 16*gibKB)},
		{"8 GiB host is scale 1", hostOnly("auto", 4, 8*gibKB)},
		{"6 GiB host: the ring rounds down to a power of two", hostOnly("auto", 2, 6*gibKB)},
		{"4 GiB host", hostOnly("auto", 2, 4*gibKB)},
		{"1962 MiB host truncates", hostOnly("auto", 1, 2009088)},
		{"512 MiB host sits on the floors", hostOnly("auto", 1, gibKB/2)},
		{"4 GiB host with 64 CPUs raises the LRU floors", hostOnly("auto", 64, 4*gibKB)},
		{"LRU floor stops at the ceiling", hostOnly("auto", 4096, gibKB)},
		{"zero CPUs counts as one", hostOnly("auto", 0, 4*gibKB)},
		{"empty setting is auto", hostOnly("", 2, 4*gibKB)},
		{"auto in upper case with spaces", hostOnly("  AUTO ", 2, 4*gibKB)},
		{"forced smallest scale", hostOnly("0.001", 1, 16*gibKB)},
		{"forced smallest scale with 64 CPUs", hostOnly("0.001", 64, 16*gibKB)},
		{"forced half without a leading zero", hostOnly(".5", 1, gibKB)},
		{"forced quarter", hostOnly("0.25", 4, 16*gibKB)},
		{"forced one on a small host", hostOnly(" 1.0 ", 2, gibKB)},
		{"forced one with a trailing dot", hostOnly("1.", 2, gibKB)},
	}
	for _, bad := range []string{"0", "0.0", "-1", "1.5", "2", "abc", "NaN", "1e-3", "0x1", "0,5", "."} {
		out = append(out, mapSizingCase{"refused setting " + bad, hostOnly(bad, 1, gibKB)})
	}
	return out
}

func memoryCases() []mapSizingCase {
	const unit = "system.slice/wafio-host-agent.service"
	const self = "0::/" + unit + "\n"
	return []mapSizingCase{
		{"limit on the unit", inUnit(self, map[string]string{unit: "536870912\n"})},
		{"smallest limit on the path wins", inUnit(self, map[string]string{
			unit: "1073741824\n", "system.slice": "536870912\n", "": "268435456\n"})},
		{"limit above the host memory", inUnit(self, map[string]string{unit: "17179869184\n"})},
		{"limit of zero is ignored", inUnit(self, map[string]string{unit: "0\n"})},
		{"max on the whole path", inUnit(self, map[string]string{unit: "max\n", "system.slice": "max\n"})},
		{"cgroup v1 is ignored", inUnit("4:memory:/x.service\n", map[string]string{"x.service": "134217728\n"})},
		{"deleted cgroup", inUnit("0::/system.slice/old.service (deleted)\n", map[string]string{
			"system.slice/old.service": "134217728\n"})},
		{"cgroup namespace root carries the limit", inUnit("0::/\n", map[string]string{"": "134217728\n"})},
		{"meminfo without MemTotal", mapSizingInput{Setting: "auto", CPUs: 1, Meminfo: "MemFree: 1 kB\n"}},
		{"MemTotal in another unit", mapSizingInput{Setting: "auto", CPUs: 1, Meminfo: "MemTotal: 2009700 MB\n"}},
		{"no meminfo", mapSizingInput{Setting: "auto", CPUs: 1}},
		{"forced scale needs no memory", mapSizingInput{Setting: "0.5", CPUs: 1}},
	}
}

func TestGoldenMapSizes(t *testing.T) {
	inputs := append(scaleCases(), memoryCases()...)
	osError := regexp.MustCompile(`open .*: no such file or directory`)
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		root := fakeRoot(t, c.in.Meminfo, c.in.SelfCgroup, c.in.MemoryMax)
		sizes, err := ResolveMapSizes(c.in.Setting, root, c.in.CPUs)
		var want any
		if err != nil {
			want = goldenError{err.Error()}
		} else {
			warning := osError.ReplaceAllString(sizes.Warning, "<os error>")
			want = mapSizingExpected{sizes.Scale, sizes.Source, sizes.MemoryBytes, sizes.MemorySource, sizes.CPUs,
				sizes.Entries, sizes.EstimatedBytes(), warning, sizes.LogLine()}
		}
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: want})
	}
	golden.Check(t, "bpf", "map_sizes", cases)
}
