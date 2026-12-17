//go:build linux

package ebpf

import (
	"fmt"

	"github.com/cilium/ebpf"
)

// GetGlobalConfig reads the current global config from BPF map.
func (m *Manager) GetGlobalConfig() (*GlobalConfigAPI, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.configMap == nil {
		return nil, fmt.Errorf("config map not loaded")
	}
	var key uint32
	var val GlobalConfig
	if err := m.configMap.Lookup(key, &val); err != nil {
		return nil, fmt.Errorf("config lookup: %w", err)
	}
	api := val.ToAPI()
	return &api, nil
}

// UpdateGlobalConfig writes a new global config to the BPF map.
func (m *Manager) UpdateGlobalConfig(api GlobalConfigAPI) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.configMap == nil {
		return fmt.Errorf("config map not loaded")
	}
	var bpf GlobalConfig
	bpf.FromAPI(api)
	var key uint32
	return m.configMap.Update(key, &bpf, ebpf.UpdateAny)
}

// GetRateConfig reads the current rate config from BPF map.
func (m *Manager) GetRateConfig() (*RateConfigAPI, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.rateConfigMap == nil {
		return nil, fmt.Errorf("rate config map not loaded")
	}
	var key uint32
	var val RateConfig
	if err := m.rateConfigMap.Lookup(key, &val); err != nil {
		return nil, fmt.Errorf("rate config lookup: %w", err)
	}
	api := val.ToAPI()
	return &api, nil
}

// UpdateRateConfig writes a new rate config to the BPF map.
func (m *Manager) UpdateRateConfig(api RateConfigAPI) error {
	if err := ValidateRateConfig(api); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.rateConfigMap == nil {
		return fmt.Errorf("rate config map not loaded")
	}
	var bpf RateConfig
	bpf.FromAPI(api)
	var key uint32
	return m.rateConfigMap.Update(key, &bpf, ebpf.UpdateAny)
}

// GetPortScanConfig reads the current port scan config from BPF map.
func (m *Manager) GetPortScanConfig() (*PortScanConfigAPI, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.portscanCfgMap == nil {
		return nil, fmt.Errorf("portscan config map not loaded")
	}
	var key uint32
	var val PortScanConfig
	if err := m.portscanCfgMap.Lookup(key, &val); err != nil {
		return nil, fmt.Errorf("portscan config lookup: %w", err)
	}
	api := val.ToAPI()
	return &api, nil
}

// UpdatePortScanConfig writes a new port scan config to the BPF map.
func (m *Manager) UpdatePortScanConfig(api PortScanConfigAPI) error {
	if err := ValidatePortScanConfig(api); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.portscanCfgMap == nil {
		return fmt.Errorf("portscan config map not loaded")
	}
	var bpf PortScanConfig
	bpf.FromAPI(api)
	var key uint32
	return m.portscanCfgMap.Update(key, &bpf, ebpf.UpdateAny)
}

// GetAnomalyConfig reads the current anomaly config from BPF map.
func (m *Manager) GetAnomalyConfig() (*AnomalyConfigAPI, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.anomalyConfigMap == nil {
		return nil, fmt.Errorf("anomaly config map not loaded")
	}
	var key uint32
	var val AnomalyConfig
	if err := m.anomalyConfigMap.Lookup(key, &val); err != nil {
		return nil, fmt.Errorf("anomaly config lookup: %w", err)
	}
	api := val.ToAPI()
	return &api, nil
}

// UpdateAnomalyConfig writes a new anomaly config to the BPF map.
func (m *Manager) UpdateAnomalyConfig(api AnomalyConfigAPI) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.anomalyConfigMap == nil {
		return fmt.Errorf("anomaly config map not loaded")
	}
	var bpf AnomalyConfig
	bpf.FromAPI(api)
	var key uint32
	return m.anomalyConfigMap.Update(key, &bpf, ebpf.UpdateAny)
}

// GetFullConfig reads all sub-configs and returns them as a single struct.
func (m *Manager) GetFullConfig() (*FullConfigAPI, error) {
	global, err := m.GetGlobalConfig()
	if err != nil {
		return nil, err
	}
	rate, err := m.GetRateConfig()
	if err != nil {
		rate = &RateConfigAPI{}
	}
	anomaly, err := m.GetAnomalyConfig()
	if err != nil {
		anomaly = &AnomalyConfigAPI{}
	}
	portScan, err := m.GetPortScanConfig()
	if err != nil {
		portScan = &PortScanConfigAPI{}
	}
	return &FullConfigAPI{
		Global:   *global,
		Rate:     *rate,
		Anomaly:  *anomaly,
		PortScan: *portScan,
	}, nil
}

// UpdateFullConfig writes all sub-configs from a single struct.
func (m *Manager) UpdateFullConfig(cfg FullConfigAPI) error {
	if err := ValidateRateConfig(cfg.Rate); err != nil {
		return err
	}
	if err := ValidatePortScanConfig(cfg.PortScan); err != nil {
		return err
	}
	if err := m.UpdateGlobalConfig(cfg.Global); err != nil {
		return fmt.Errorf("global: %w", err)
	}
	if err := m.UpdateRateConfig(cfg.Rate); err != nil {
		return fmt.Errorf("rate: %w", err)
	}
	if err := m.UpdateAnomalyConfig(cfg.Anomaly); err != nil {
		return fmt.Errorf("anomaly: %w", err)
	}
	if err := m.UpdatePortScanConfig(cfg.PortScan); err != nil {
		return fmt.Errorf("port_scan: %w", err)
	}
	return nil
}
