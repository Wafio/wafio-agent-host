package ebpf

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type geoRecord struct {
	Mode         string `json:"mode"`
	AllowSinceNs uint64 `json:"allow_since_ns"`
}

type geoRange struct {
	Prefix string `json:"prefix"`
	Value  uint8  `json:"value"` // 1 blocked, 2 allowed
}

type geoWritesInput struct {
	Ranges   []geoRange `json:"ranges"`      // what the tries hold
	Record   *geoRecord `json:"mode_record"` // null: the object has no wafio_geo_config
	Mode     string     `json:"mode"`
	Prefixes []string   `json:"prefixes"`
}

type geoWrite struct {
	Op     string     `json:"op"` // "put", "del" or "mode"
	Prefix string     `json:"prefix,omitempty"`
	Value  uint8      `json:"value,omitempty"`
	Record *geoRecord `json:"mode_record,omitempty"`
}

type geoWritesExpected struct {
	Writes []geoWrite `json:"writes"`
	V4     int        `json:"v4"`
	V6     int        `json:"v6"`
}

// recordingGeoStore is a fakeGeoStore that keeps every write, in order.
type recordingGeoStore struct {
	*fakeGeoStore
	writes []geoWrite
}

func (r *recordingGeoStore) putGeoRange(p netip.Prefix, v uint8) error {
	r.writes = append(r.writes, geoWrite{Op: "put", Prefix: p.String(), Value: v})
	return r.fakeGeoStore.putGeoRange(p, v)
}

func (r *recordingGeoStore) deleteGeoRange(p netip.Prefix) error {
	r.writes = append(r.writes, geoWrite{Op: "del", Prefix: p.String()})
	return r.fakeGeoStore.deleteGeoRange(p)
}

func (r *recordingGeoStore) setGeoConfig(cfg GeoConfig) error {
	if r.mode != nil {
		r.writes = append(r.writes, geoWrite{Op: "mode",
			Record: &geoRecord{geoModeName(cfg.Mode), cfg.AllowSinceNs}})
	}
	return r.fakeGeoStore.setGeoConfig(cfg)
}

func runGeoWrites(name string, in geoWritesInput) golden.Case {
	s := &recordingGeoStore{fakeGeoStore: newFakeGeoStore(in.Record != nil), writes: []geoWrite{}}
	if in.Record != nil {
		*s.mode, s.since = in.Record.Mode == GeoModeAllow, in.Record.AllowSinceNs
	}
	for _, r := range in.Ranges {
		p := netip.MustParsePrefix(r.Prefix)
		s.ranges[p] = r.Value
		*s.count(p.Addr().Is6())++
	}
	prefixes := []netip.Prefix{}
	for _, p := range in.Prefixes {
		prefixes = append(prefixes, netip.MustParsePrefix(p))
	}
	v4, v6, err := applyGeoRanges(s, in.Mode, prefixes)
	if err != nil {
		return golden.Case{Name: name, Input: in, Expected: goldenError{err.Error()}}
	}
	return golden.Case{Name: name, Input: in, Expected: geoWritesExpected{s.writes, v4, v6}}
}

func TestGoldenGeoWrites(t *testing.T) {
	ranges := func(value uint8, p ...string) []geoRange {
		out := []geoRange{}
		for _, s := range p {
			out = append(out, geoRange{s, value})
		}
		return out
	}
	block := &geoRecord{Mode: GeoModeBlock}
	allow := &geoRecord{Mode: GeoModeAllow, AllowSinceNs: 77}
	two := []string{"198.51.100.0/24", "10.0.0.0/8"}
	blocked := ranges(geoCIDRBlocked, "10.0.0.0/8", "192.0.2.0/24")
	allowed := ranges(geoCIDRAllowed, "10.0.0.0/8", "192.0.2.0/24")
	inputs := []struct {
		name string
		in   geoWritesInput
	}{
		{"first block list", geoWritesInput{ranges(1), block, GeoModeBlock, two}},
		{"changed block list", geoWritesInput{blocked, block, GeoModeBlock, two}},
		{"block list merged before writing", geoWritesInput{ranges(1), block, GeoModeBlock,
			[]string{"10.0.1.0/24", "10.0.0.0/24", "2001:db8::/48", "::ffff:11.0.0.0/104"}}},
		{"block list cleared", geoWritesInput{blocked, block, GeoModeBlock, []string{}}},
		{"same block list", geoWritesInput{blocked, block, GeoModeBlock, []string{"10.0.0.0/8", "192.0.2.0/24"}}},
		{"block to allow writes ranges first", geoWritesInput{blocked, block, GeoModeAllow, two}},
		{"allow to allow keeps the start time", geoWritesInput{allowed, allow, GeoModeAllow, two}},
		{"allow to block switches the mode first", geoWritesInput{allowed, allow, GeoModeBlock, two}},
		{"allow without the mode record", geoWritesInput{ranges(1), nil, GeoModeAllow, two}},
		{"block without the mode record", geoWritesInput{blocked, nil, GeoModeBlock, two}},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		c.in.Ranges = slices.Clone(c.in.Ranges)
		cases = append(cases, runGeoWrites(c.name, c.in))
	}
	golden.Check(t, "firewall", "geo_writes", cases)
}
