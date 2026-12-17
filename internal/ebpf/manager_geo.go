//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// The ingress allowlist and blocklist operations (prefixes in LPM tries)
// live in ip_lists_linux.go.

// BlockCountry marks a country code as blocked in the geo_blocked map.
func (m *Manager) BlockCountry(code string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.geoBlockedMap == nil {
		return fmt.Errorf("geo_blocked map not loaded")
	}
	if len(code) != 2 {
		return fmt.Errorf("invalid country code: %s (must be 2 chars)", code)
	}
	key := PackCountry(code[0], code[1])
	val := GeoCountryVal{Blocked: 1}
	return m.geoBlockedMap.Update(key, &val, ebpf.UpdateAny)
}

// UnblockCountry removes a country from the geo_blocked map.
func (m *Manager) UnblockCountry(code string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.geoBlockedMap == nil {
		return fmt.Errorf("geo_blocked map not loaded")
	}
	if len(code) != 2 {
		return fmt.Errorf("invalid country code: %s", code)
	}
	key := PackCountry(code[0], code[1])
	return m.geoBlockedMap.Delete(key)
}

// ListBlockedCountries returns all currently blocked country codes.
func (m *Manager) ListBlockedCountries() ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.geoBlockedMap == nil {
		return nil, fmt.Errorf("geo_blocked map not loaded")
	}
	var countries []string
	var key uint16
	var val GeoCountryVal
	iter := m.geoBlockedMap.Iterate()
	for iter.Next(&key, &val) {
		if val.Blocked == 1 {
			countries = append(countries, UnpackCountry(key))
		}
	}
	return countries, iter.Err()
}

// Egress blocklist operations (addresses and the family-wide entries in
// the hash, other prefixes in the egress tries) live in ip_lists_linux.go.

// LoadGeoIPEntry adds a single IP→country mapping to the geoip map.
func (m *Manager) LoadGeoIPEntry(ip net.IP, countryCode string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.geoipMap == nil {
		return fmt.Errorf("geoip map not loaded")
	}
	if len(countryCode) != 2 {
		return fmt.Errorf("invalid country code: %s", countryCode)
	}
	key := IPKeyFromIP(ip)
	val := GeoVal{
		CountryCode: PackCountry(countryCode[0], countryCode[1]),
		Action:      1, // ACTION_DROP (actual decision by geo_blocked map)
	}
	return m.geoipMap.Update(key, &val, ebpf.UpdateAny)
}

// geoCIDRv4Key mirrors struct geo_cidr_v4_key in wafio_xdp.c.
// Must be packed: prefixlen (4 bytes) + addr (4 bytes).
type geoCIDRv4Key struct {
	Prefixlen uint32
	Addr      [4]byte
}

// geoCIDRv6Key mirrors struct geo_cidr_v6_key.
type geoCIDRv6Key struct {
	Prefixlen uint32
	Addr      [16]byte
}

// GeoAllowSupported reports whether the loaded XDP object can enforce geo
// allow mode (it has wafio_geo_config and both geo LPM tries).
func (m *Manager) GeoAllowSupported() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.geoConfigMap != nil && m.geoCIDR4Map != nil && m.geoCIDR6Map != nil
}

// GeoState returns the geo mode, countries and range counts the last
// ApplyGeoRanges left in the dataplane (block with no ranges after a load).
func (m *Manager) GeoState() GeoRangeState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.geoState
	st.Countries = slices.Clone(st.Countries)
	return st
}

// ApplyGeoRanges makes the geo LPM tries hold exactly the given ranges for
// mode (block or allow) and switches the XDP geo mode, in the order
// syncGeo documents. countries is recorded for GeoState only.
func (m *Manager) ApplyGeoRanges(mode string, countries []string, prefixes []netip.Prefix) error {
	mode, ok := NormalizeGeoMode(mode)
	if !ok {
		return fmt.Errorf("invalid geo mode")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.geoCIDR4Map == nil || m.geoCIDR6Map == nil {
		if mode == GeoModeAllow {
			return ErrGeoAllowUnsupported
		}
		return nil // no geo tries (mock environment): nothing to enforce
	}
	v4, v6, err := applyGeoRanges(m.geoStore(), mode, prefixes)
	if err != nil {
		// The maps may hold part of the change; the caller restores its
		// snapshot (CaptureGeo / RestoreGeo), and GeoState keeps the last
		// complete apply.
		return err
	}
	m.geoState = GeoRangeState{Mode: mode, Countries: slices.Clone(countries), RangesV4: v4, RangesV6: v6}
	return nil
}

// CaptureGeo snapshots the geo tries, the mode record and GeoState; nil
// without geo tries.
func (m *Manager) CaptureGeo() (*GeoSnapshot, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.captureGeoLocked()
}

func (m *Manager) captureGeoLocked() (*GeoSnapshot, error) {
	if m.geoCIDR4Map == nil || m.geoCIDR6Map == nil {
		return nil, nil
	}
	snap, err := captureGeo(m.geoStore())
	if err != nil {
		return nil, fmt.Errorf("snapshot geo: %w", err)
	}
	snap.state = m.geoState
	snap.state.Countries = slices.Clone(m.geoState.Countries)
	return snap, nil
}

// RestoreGeo puts a CaptureGeo snapshot back by diff (syncGeo): the mode
// record exactly as captured (allow_since_ns included), the ranges in an
// order that never unlists an allowed source while allow mode is on, and
// GeoState.
func (m *Manager) RestoreGeo(snap *GeoSnapshot) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restoreGeoLocked(snap)
}

func (m *Manager) restoreGeoLocked(snap *GeoSnapshot) error {
	if snap == nil || m.geoCIDR4Map == nil || m.geoCIDR6Map == nil {
		return nil
	}
	if err := syncGeo(m.geoStore(), snap.ranges, snap.cfg, snap.hasMode && m.geoConfigMap != nil); err != nil {
		m.reconcileGeoStateLocked()
		return fmt.Errorf("rollback geo: %w", err)
	}
	m.geoState = snap.state
	return nil
}

// reconcileGeoStateLocked makes GeoState describe what the maps hold after
// a failed restore: the live mode and the ranges counted; the countries are
// unknown. The local API and the lockout guard read the mode from it.
func (m *Manager) reconcileGeoStateLocked() {
	st := GeoRangeState{Mode: m.liveGeoMode()}
	if ranges, err := m.geoStore().listGeoRanges(); err == nil {
		for p := range ranges {
			if p.Addr().Is4() {
				st.RangesV4++
			} else {
				st.RangesV6++
			}
		}
	}
	m.geoState = st
}

// SetGeoLocalSubnets makes wafio_geo_local4/6 hold exactly the host's
// subnets of the interface XDP is attached to (allow mode admits a private
// UDP source only from
// them), adding before removing. Objects without the maps ignore it.
func (m *Manager) SetGeoLocalSubnets(prefixes []netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.geoLocal4Map == nil || m.geoLocal6Map == nil {
		return nil
	}
	want := make(map[netip.Prefix]bool, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() {
			want[p.Masked()] = true
		}
	}
	if len(want) > geoLocalCapacity {
		return fmt.Errorf("%d interface subnets exceed the %d the geo local table holds", len(want), geoLocalCapacity)
	}
	local := geoMapStore{v4: m.geoLocal4Map, v6: m.geoLocal6Map}
	existing, err := local.listGeoRanges()
	if err != nil {
		return err
	}
	for p := range want {
		if _, ok := existing[p]; !ok {
			if err := local.putGeoRange(p, 1); err != nil {
				return err
			}
		}
	}
	for p := range existing {
		if !want[p] {
			if err := local.deleteGeoRange(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// SetGeoDegraded records why the desired geo policy is not enforced (code),
// what the dataplane holds instead (state: kept, ranges_cleared, mixed) and
// the detail; an empty code clears it. Status reports it.
func (m *Manager) SetGeoDegraded(code, state, message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.geoDegradedCode, m.geoDegradedState, m.geoDegradedMessage = code, state, message
}

// geoStore is geoRangeStore over the geo maps. The caller holds Manager.mu.
func (m *Manager) geoStore() geoMapStore {
	return geoMapStore{v4: m.geoCIDR4Map, v6: m.geoCIDR6Map, mode: m.geoConfigMap}
}

// geoMapStore is geoRangeStore over two LPM tries (and the mode record).
// The caller holds Manager.mu.
type geoMapStore struct{ v4, v6, mode *ebpf.Map }

func (s geoMapStore) listGeoRanges() (map[netip.Prefix]uint8, error) {
	out := make(map[netip.Prefix]uint8)
	var k4 geoCIDRv4Key
	var v uint8
	it := s.v4.Iterate()
	for it.Next(&k4, &v) {
		if k4.Prefixlen > 32 {
			continue
		}
		out[netip.PrefixFrom(netip.AddrFrom4(k4.Addr), int(k4.Prefixlen))] = v
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	var k6 geoCIDRv6Key
	it = s.v6.Iterate()
	for it.Next(&k6, &v) {
		if k6.Prefixlen > 128 {
			continue
		}
		out[netip.PrefixFrom(netip.AddrFrom16(k6.Addr), int(k6.Prefixlen))] = v
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s geoMapStore) putGeoRange(p netip.Prefix, value uint8) error {
	if p.Addr().Is4() {
		return s.v4.Update(geoCIDRv4Key{Prefixlen: u32FromInt(p.Bits()), Addr: p.Addr().As4()}, &value, ebpf.UpdateAny)
	}
	return s.v6.Update(geoCIDRv6Key{Prefixlen: u32FromInt(p.Bits()), Addr: p.Addr().As16()}, &value, ebpf.UpdateAny)
}

func (s geoMapStore) deleteGeoRange(p netip.Prefix) error {
	var err error
	if p.Addr().Is4() {
		err = s.v4.Delete(geoCIDRv4Key{Prefixlen: u32FromInt(p.Bits()), Addr: p.Addr().As4()})
	} else {
		err = s.v6.Delete(geoCIDRv6Key{Prefixlen: u32FromInt(p.Bits()), Addr: p.Addr().As16()})
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func (s geoMapStore) geoConfig() (GeoConfig, bool, error) {
	if s.mode == nil {
		return GeoConfig{}, false, nil
	}
	var cfg GeoConfig
	if err := s.mode.Lookup(uint32(0), &cfg); err != nil {
		return GeoConfig{}, true, err
	}
	return cfg, true, nil
}

func (s geoMapStore) setGeoConfig(cfg GeoConfig) error {
	if s.mode == nil {
		return nil
	}
	return s.mode.Update(uint32(0), &cfg, ebpf.UpdateAny)
}

// ktimeNow reads CLOCK_MONOTONIC, the clock bpf_ktime_get_ns() reads.
func (s geoMapStore) ktimeNow() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return u64FromInt64(ts.Nano())
}

// liveGeoMode reads wafio_geo_config (block when the object has none).
// The caller holds Manager.mu.
func (m *Manager) liveGeoMode() string {
	cfg, _, err := m.geoStore().geoConfig()
	if err != nil {
		return GeoModeBlock
	}
	return geoModeName(cfg.Mode)
}
