package ebpf

import (
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

// The *Words types are the u32 and u64 fields of the C config records.
type globalWords struct {
	Enabled         uint32 `json:"enabled"`
	Mode            uint32 `json:"mode"`
	LogAllowed      uint32 `json:"log_allowed"`
	LogBlocked      uint32 `json:"log_blocked"`
	EnableConntrack uint32 `json:"enable_conntrack"`
	EnableSynflood  uint32 `json:"enable_synflood"`
	EnableRatelimit uint32 `json:"enable_ratelimit"`
	EnableGeoblock  uint32 `json:"enable_geoblock"`
	MaxPayloadBytes uint32 `json:"max_payload_bytes"`
}

type rateWords struct {
	WindowNs       uint64 `json:"window_ns"`
	MaxPPS         uint32 `json:"max_pps"`
	MaxBPS         uint32 `json:"max_bps"`
	MaxSynPPS      uint32 `json:"max_syn_pps"`
	BurstPPS       uint32 `json:"burst_pps"`
	BurstSyn       uint32 `json:"burst_syn"`
	Action         uint32 `json:"action"`
	SynPressurePPS uint32 `json:"syn_pressure_pps"`
}

type anomalyWords struct {
	DetectXmas    uint32 `json:"detect_xmas"`
	DetectNull    uint32 `json:"detect_null"`
	DetectFinOnly uint32 `json:"detect_fin_only"`
	Action        uint32 `json:"action"`
}

type portScanWords struct {
	WindowNs       uint64 `json:"window_ns"`
	MaxUniquePorts uint32 `json:"max_unique_ports"`
	Action         uint32 `json:"action"`
}

type configExpected struct {
	Global   globalWords   `json:"global"`
	Rate     rateWords     `json:"rate"`
	Anomaly  anomalyWords  `json:"anomaly"`
	PortScan portScanWords `json:"port_scan"`
}

// configWords is what UpdateFullConfig writes for cfg.
func configWords(cfg FullConfigAPI) (configExpected, error) {
	if err := ValidateRateConfig(cfg.Rate); err != nil {
		return configExpected{}, err
	}
	if err := ValidatePortScanConfig(cfg.PortScan); err != nil {
		return configExpected{}, err
	}
	var g GlobalConfig
	var r RateConfig
	var a AnomalyConfig
	var p PortScanConfig
	g.FromAPI(cfg.Global)
	r.FromAPI(cfg.Rate)
	a.FromAPI(cfg.Anomaly)
	p.FromAPI(cfg.PortScan)
	return configExpected{
		globalWords{g.Enabled, g.Mode, g.LogAllowed, g.LogBlocked, g.EnableConntrack, g.EnableSynflood,
			g.EnableRatelimit, g.EnableGeoblock, g.MaxPayloadBytes},
		rateWords{r.WindowNs, r.MaxPPS, r.MaxBPS, r.MaxSynPPS, r.BurstPPS, r.BurstSyn, r.Action, r.SynPressurePPS},
		anomalyWords{a.DetectXmas, a.DetectNull, a.DetectFinOnly, a.Action},
		portScanWords{p.WindowNs, p.MaxUniquePorts, p.Action},
	}, nil
}

func TestGoldenConfigValues(t *testing.T) {
	full := FullConfigAPI{
		Global: GlobalConfigAPI{Enabled: true, LogBlocked: true, EnableConntrack: true, EnableSynflood: true,
			EnableRatelimit: true, EnableGeoblock: true, MaxPayloadBytes: 1024},
		Rate: RateConfigAPI{WindowMs: 1000, MaxPPS: 10000, MaxBPS: 1 << 24, MaxSynPPS: 100, BurstPPS: 500,
			BurstSyn: 20, DropOnLimit: true, SynPressurePPS: 5000},
		Anomaly:  AnomalyConfigAPI{DetectXmas: true, DetectNull: true, DetectFinOnly: true, DropOnDetect: true},
		PortScan: PortScanConfigAPI{Enabled: true, WindowMs: 5000, MaxUniquePorts: 20, DropOnDetect: true},
	}
	with := func(f func(*FullConfigAPI)) FullConfigAPI {
		c := full
		f(&c)
		return c
	}
	inputs := []struct {
		name string
		cfg  FullConfigAPI
	}{
		{"everything on", full},
		{"everything off", FullConfigAPI{}},
		{"monitor only and log actions", with(func(c *FullConfigAPI) {
			c.Global.MonitorOnly, c.Global.LogAllowed = true, true
			c.Rate.DropOnLimit, c.Anomaly.DropOnDetect, c.PortScan.DropOnDetect = false, false, false
		})},
		{"port scan off drops its values", with(func(c *FullConfigAPI) { c.PortScan.Enabled = false })},
		{"port scan off is not checked", with(func(c *FullConfigAPI) { c.PortScan = PortScanConfigAPI{MaxUniquePorts: 99} })},
		{"default rate window", with(func(c *FullConfigAPI) { c.Rate.WindowMs = 0 })},
		{"rate window too short", with(func(c *FullConfigAPI) { c.Rate.WindowMs = 9 })},
		{"rate window too long", with(func(c *FullConfigAPI) { c.Rate.WindowMs = 60001 })},
		{"packet rate and burst overflow", with(func(c *FullConfigAPI) { c.Rate.MaxPPS = ^uint32(0) })},
		{"SYN rate and burst overflow", with(func(c *FullConfigAPI) { c.Rate.MaxSynPPS = ^uint32(0) })},
		{"port scan without a threshold", with(func(c *FullConfigAPI) { c.PortScan.MaxUniquePorts = 0 })},
		{"port scan threshold above the table", with(func(c *FullConfigAPI) { c.PortScan.MaxUniquePorts = 33 })},
		{"port scan window too short", with(func(c *FullConfigAPI) { c.PortScan.WindowMs = 9 })},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		var want any
		if words, err := configWords(c.cfg); err != nil {
			want = goldenError{err.Error()}
		} else {
			want = words
		}
		cases = append(cases, golden.Case{Name: c.name, Input: c.cfg, Expected: want})
	}
	golden.Check(t, "firewall", "config_values", cases)
}
