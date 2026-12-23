package agent

import (
	"fmt"
	"net/netip"
	"testing"

	wafebpf "github.com/wafio/wafio-agent-host/internal/ebpf"
	"github.com/wafio/wafio-agent-host/internal/golden"
)

type geoDataset struct {
	Ranges     map[string][]string `json:"ranges"` // country -> prefixes
	Unreadable bool                `json:"unreadable"`
}

func (d geoDataset) ResolveGeoRanges(codes []string) ([]netip.Prefix, error) {
	if d.Unreadable {
		return nil, fmt.Errorf("%w: bad file", ErrGeoDatasetUnreadable)
	}
	var out []netip.Prefix
	for _, code := range codes {
		for _, p := range d.Ranges[code] {
			out = append(out, netip.MustParsePrefix(p))
		}
	}
	return out, nil
}

type geoPlanInput struct {
	GeoblockEnabled *bool                  `json:"geoblock_enabled"` // null: the state has no config section
	GeoMode         string                 `json:"geo_mode"`
	GeoBlocked      []wafebpf.CountryEntry `json:"geo_blocked"` // null: not carried
	GeoAllowed      []string               `json:"geo_allowed"`
	Exemptions      bool                   `json:"exemptions"` // what the attached objects can do
	GeoAllow        bool                   `json:"geo_allow"`
	Dataset         *geoDataset            `json:"dataset"`         // null: none loaded
	CurrentBlocked  []string               `json:"current_blocked"` // the reactive country map
}

type geoPlanExpected struct {
	Apply        bool     `json:"apply"`
	Mode         string   `json:"mode"`
	Blocked      []string `json:"blocked"`
	Codes        []string `json:"codes"`
	Prefixes     []string `json:"prefixes"`
	DegradedCode string   `json:"degraded_code"`
	// Writes are the dataplane calls: "subnets N" (the attached interface's own, here 192.168.1.0/24),
	// "block CC" and "unblock CC" (reactive country map), "ranges MODE CODES COUNT" (the range swap).
	Writes       []string `json:"writes"`
	StatusCode   string   `json:"status_code"`
	StatusState  string   `json:"status_state"`
	StatusReason string   `json:"status_reason"`
}

func runGeoPlan(name string, in geoPlanInput) golden.Case {
	s := &ebpfDesiredState{GeoMode: in.GeoMode, GeoBlocked: in.GeoBlocked, GeoAllowed: in.GeoAllowed}
	if in.GeoblockEnabled != nil {
		s.Config = &wafebpf.FullConfigAPI{Global: wafebpf.GlobalConfigAPI{EnableGeoblock: *in.GeoblockEnabled}}
	}
	var src geoRangeResolver
	if in.Dataset != nil {
		src = *in.Dataset
	}
	plan := planGeo(s, firewallEnv{exemptions: in.Exemptions, geoAllow: in.GeoAllow}, src)
	dp := &fakeGeoDataplane{blocked: append([]string{}, in.CurrentBlocked...)}
	applyGeoState(dp, plan, func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, nil
	})
	want := geoPlanExpected{Apply: plan.apply, Mode: plan.mode, Blocked: append([]string{}, plan.blocked...),
		Codes: append([]string{}, plan.codes...), Prefixes: []string{}, Writes: []string{},
		StatusCode: dp.code, StatusState: dp.state, StatusReason: dp.msg}
	for _, p := range plan.prefixes {
		want.Prefixes = append(want.Prefixes, p.String())
	}
	if plan.degraded != nil {
		want.DegradedCode = geoDegradedCode(plan.degraded)
	}
	for _, w := range dp.log {
		if w != "capture" {
			want.Writes = append(want.Writes, w)
		}
	}
	return golden.Case{Name: name, Input: in, Expected: want}
}

func noDatasetDifference(rust geoPlanExpected) *golden.Difference {
	rust.DegradedCode, rust.StatusCode = "GEO_DATASET_MISSING", "GEO_DATASET_MISSING"
	rust.StatusState = "ranges_cleared"
	rust.StatusReason = "no GeoIP country database is loaded on the host agent (security data geoip-country): " +
		"the blocked countries are not blocked"
	rust.Writes = []string{"unblock CN", "block ID", "block SG", "ranges block  0"}
	return &golden.Difference{
		Reason: "Only the addresses looked up in the GeoIP country database reach the blocked-country map, so " +
			"without a database no country is blocked. The status says so instead of reporting success.",
		Expected: rust,
	}
}

func TestGoldenGeoPlan(t *testing.T) {
	yes, no := true, false
	data := &geoDataset{Ranges: map[string][]string{"ID": {"10.0.0.0/8", "2001:db8::/32"}, "SG": {"11.0.0.0/8"}}}
	countries := []wafebpf.CountryEntry{{Code: "id", Blocked: true}, {Code: "SG", Blocked: true},
		{Code: "ID", Blocked: true}, {Code: "US", Blocked: false}, {Code: "IDN", Blocked: true}}
	block := geoPlanInput{GeoblockEnabled: &yes, GeoBlocked: countries, Dataset: data, Exemptions: true,
		GeoAllow: true, CurrentBlocked: []string{"CN"}}
	allow := block
	allow.GeoMode, allow.GeoAllowed = "allow", []string{"id", "??", " sg "}
	edit := func(in geoPlanInput, f func(*geoPlanInput)) geoPlanInput {
		f(&in)
		return in
	}
	inputs := []struct {
		name string
		in   geoPlanInput
	}{
		{"block list", block},
		{"block list without a config section", edit(block, func(i *geoPlanInput) { i.GeoblockEnabled = nil })},
		{"mode in upper case", edit(block, func(i *geoPlanInput) { i.GeoMode = " BLOCK " })},
		{"state that says nothing about geo", edit(block, func(i *geoPlanInput) { i.GeoBlocked = nil })},
		{"empty block list", edit(block, func(i *geoPlanInput) { i.GeoBlocked = []wafebpf.CountryEntry{} })},
		{"block without a dataset", edit(block, func(i *geoPlanInput) { i.Dataset = nil })},
		{"block with an unreadable dataset", edit(block, func(i *geoPlanInput) {
			i.Dataset = &geoDataset{Unreadable: true}
		})},
		{"geo switched off", edit(allow, func(i *geoPlanInput) { i.GeoblockEnabled = &no })},
		{"unknown mode", edit(block, func(i *geoPlanInput) { i.GeoMode = "deny" })},
		{"allow list", allow},
		{"allow on old objects", edit(allow, func(i *geoPlanInput) { i.Exemptions = false })},
		{"allow without the mode record", edit(allow, func(i *geoPlanInput) { i.GeoAllow = false })},
		{"allow without a dataset", edit(allow, func(i *geoPlanInput) { i.Dataset = nil })},
		{"allow with an unreadable dataset", edit(allow, func(i *geoPlanInput) {
			i.Dataset = &geoDataset{Unreadable: true}
		})},
		{"allow with no ranges for the countries", edit(allow, func(i *geoPlanInput) {
			i.GeoAllowed = []string{"NZ"}
		})},
		{"allow with no country", edit(allow, func(i *geoPlanInput) { i.GeoAllowed = nil })},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		gc := runGeoPlan(c.name, c.in)
		if c.name == "block without a dataset" {
			gc.Differs = noDatasetDifference(gc.Expected.(geoPlanExpected))
		}
		cases = append(cases, gc)
	}
	golden.Check(t, "firewall", "geo_plan", cases)
}

type prepInput struct {
	Allowlist       []wafebpf.AllowlistEntry   `json:"allowlist"` // null: not carried
	AllowlistScoped []wafebpf.AllowlistEntry   `json:"allowlist_scoped"`
	PortScan        *wafebpf.PortScanConfigAPI `json:"port_scan"` // null: no config section
	ScopesSupported bool                       `json:"scopes_supported"`
}

type preparedEntry struct {
	IP    string              `json:"ip"`
	Ports []wafebpf.PortScope `json:"ports,omitempty"`
}

type prepExpected struct {
	Allowlist []preparedEntry            `json:"allowlist"`
	Skipped   int                        `json:"skipped"`
	PortScan  *wafebpf.PortScanConfigAPI `json:"port_scan"`
}

func TestGoldenStatePreparation(t *testing.T) {
	ssh := []wafebpf.PortScope{{Proto: "tcp", From: 22}}
	plain := []wafebpf.AllowlistEntry{{IP: "10.0.0.1"}}
	mixed := []wafebpf.AllowlistEntry{{IP: "10.0.0.2", Ports: ssh}, {IP: "10.0.0.1"}}
	scopedKey := []wafebpf.AllowlistEntry{{IP: "10.0.0.3", Ports: ssh}, {IP: "10.0.0.4"}}
	scan := func(ports uint32, enabled bool) *wafebpf.PortScanConfigAPI {
		return &wafebpf.PortScanConfigAPI{Enabled: enabled, WindowMs: 1000, MaxUniquePorts: ports, DropOnDetect: true}
	}
	inputs := []struct {
		name string
		in   prepInput
	}{
		{"nothing carried", prepInput{ScopesSupported: true}},
		{"scoped entries follow the others", prepInput{Allowlist: mixed, AllowlistScoped: scopedKey,
			ScopesSupported: true}},
		{"scoped entries dropped on old objects", prepInput{Allowlist: mixed, AllowlistScoped: scopedKey}},
		{"only the scoped key", prepInput{AllowlistScoped: scopedKey, ScopesSupported: true}},
		{"only the scoped key on old objects empties the list", prepInput{AllowlistScoped: scopedKey}},
		{"plain list", prepInput{Allowlist: plain}},
		{"port scan threshold within the limit", prepInput{PortScan: scan(32, true), ScopesSupported: true}},
		{"port scan threshold above the limit", prepInput{PortScan: scan(128, true), ScopesSupported: true}},
		{"disabled port scan is left alone", prepInput{PortScan: scan(128, false), ScopesSupported: true}},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		s := &ebpfDesiredState{Allowlist: c.in.Allowlist, AllowlistScoped: c.in.AllowlistScoped}
		if c.in.PortScan != nil {
			s.Config = &wafebpf.FullConfigAPI{PortScan: *c.in.PortScan}
		}
		want := prepExpected{Skipped: mergeScopedAllowlist(s, c.in.ScopesSupported)}
		normalizeEBPFState(s)
		if s.Config != nil {
			want.PortScan = &s.Config.PortScan
		}
		if s.Allowlist != nil {
			want.Allowlist = []preparedEntry{}
		}
		for _, e := range s.Allowlist {
			want.Allowlist = append(want.Allowlist, preparedEntry{e.IP, e.Ports})
		}
		cases = append(cases, golden.Case{Name: c.name, Input: c.in, Expected: want})
	}
	golden.Check(t, "firewall", "state_prep", cases)
}
