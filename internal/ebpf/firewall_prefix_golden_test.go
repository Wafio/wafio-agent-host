package ebpf

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/wafio/wafio-agent-host/internal/golden"
)

type prefixesExpected struct {
	Prefixes []string `json:"prefixes"` // map keys the entry occupies, always with a length
	Keys     []string `json:"keys"`     // how the lists spell them
}

func TestGoldenIPPrefixes(t *testing.T) {
	entries := []struct{ name, entry string }{
		{"IPv4 address", "10.0.0.1"},
		{"spaces around", "  10.0.0.1 "},
		{"CIDR with host bits", "10.0.0.7/24"},
		{"every IPv4 address", "0.0.0.0/0"},
		{"every IPv6 address", "::/0"},
		{"IPv6 address in upper case", "2001:DB8:0:0::1"},
		{"IPv6 prefix", "2001:db8::5/32"},
		{"mapped address", "::ffff:192.0.2.1"},
		{"mapped prefix", "::ffff:192.0.2.9/120"},
		{"mapped block of all IPv4", "::ffff:0:0/96"},
		{"mapped prefix shorter than 96 stays IPv6", "::ffff:192.0.2.0/80"},
		{"range of one block", "192.0.2.0-192.0.2.255"},
		{"range of one address", "192.0.2.1-192.0.2.1"},
		{"range with spaces", "192.0.2.1 - 192.0.2.6"},
		{"range across a byte boundary", "10.0.0.255-10.0.1.1"},
		{"whole space as a range", "0.0.0.0-255.255.255.255"},
		{"widest cover", "0.0.0.1-255.255.255.254"},
		{"mapped range", "::ffff:10.0.0.1-10.0.0.2"},
		{"empty", ""},
		{"blank", "   "},
		{"not an address", "example.com"},
		{"octet too large", "10.0.0.256"},
		{"leading zero", "010.0.0.1"},
		{"length too large", "10.0.0.1/33"},
		{"reversed range", "10.0.0.2-10.0.0.1"},
		{"IPv6 range", "2001:db8::1-2001:db8::2"},
		{"open range", "10.0.0.1-"},
		{"zone", "fe80::1%eth0"},
		{"long input is clipped in the message", strings.Repeat("x", 40)},
	}
	cases := make([]golden.Case, 0, len(entries))
	for _, c := range entries {
		var want any
		prefixes, err := IPListPrefixes(c.entry)
		if err != nil {
			want = goldenError{err.Error()}
		} else {
			ok := prefixesExpected{Prefixes: prefixStrings(prefixes)}
			for _, p := range prefixes {
				ok.Keys = append(ok.Keys, PrefixKey(p))
			}
			want = ok
		}
		cases = append(cases, golden.Case{Name: c.name, Input: c.entry, Expected: want})
	}
	golden.Check(t, "firewall", "prefixes", cases)
}

type mergedExpected struct {
	V4 []string `json:"v4"`
	V6 []string `json:"v6"`
}

func TestGoldenGeoMerge(t *testing.T) {
	inputs := []struct {
		name     string
		prefixes []string
	}{
		{"nothing", []string{}},
		{"duplicates", []string{"10.0.0.0/24", "10.0.0.0/24"}},
		{"contained prefixes", []string{"10.0.0.128/25", "10.0.0.0/24", "10.0.0.5/32"}},
		{"siblings become their parent", []string{"10.0.1.0/24", "10.0.0.0/24"}},
		{"merges cascade", []string{"10.0.0.192/26", "10.0.0.0/26", "10.0.0.128/26", "10.0.0.64/26"}},
		{"neighbours that are not siblings", []string{"10.0.0.1/32", "10.0.0.2/32"}},
		{"both halves of the space", []string{"0.0.0.0/1", "128.0.0.0/1"}},
		{"families apart", []string{"2001:db8:1::/48", "10.0.0.0/8", "2001:db8::/48"}},
		{"mapped prefixes count as IPv4", []string{"::ffff:10.0.0.0/104", "::ffff:0:0/80", "11.0.0.0/8"}},
		{"host bits are masked", []string{"192.0.2.77/24"}},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		in := make([]netip.Prefix, len(c.prefixes))
		for i, s := range c.prefixes {
			in[i] = netip.MustParsePrefix(s)
		}
		v4, v6, err := GeoRangesFit(in)
		if err != nil {
			t.Fatal(err)
		}
		gc := golden.Case{Name: c.name, Input: c.prefixes,
			Expected: mergedExpected{prefixStrings(v4), prefixStrings(v6)}}
		if c.name == "mapped prefixes count as IPv4" {
			gc.Differs = &golden.Difference{
				Reason:   "A mapped prefix shorter than /96 is no IPv4 range, so it stays the IPv6 prefix it is.",
				Expected: mergedExpected{[]string{"10.0.0.0/7"}, []string{"::/80"}},
			}
		}
		cases = append(cases, gc)
	}
	golden.Check(t, "firewall", "geo_merge", cases)
}

type nestingInput struct {
	Now   time.Time   `json:"now"`
	Allow []listEntry `json:"allow"`
	Block []listEntry `json:"block"`
}

type nestingExpected struct {
	Error string `json:"error"` // "" when accepted
}

func TestGoldenListNesting(t *testing.T) {
	deep := []string{"10.1.1.1", "10.1.1.0/28", "10.1.1.0/24", "10.1.0.0/16", "10.0.0.0/8"}
	expiring := func(ips ...string) []listEntry {
		out := []listEntry{}
		for _, ip := range ips {
			out = append(out, until(ip, listLater))
		}
		return out
	}
	permanentAt := func(i int) []listEntry {
		out := expiring(deep...)
		out[i].ExpiresAt = nil
		return out
	}
	scopedDeep := []listEntry{}
	for _, ip := range deep {
		scopedDeep = append(scopedDeep, scoped(ip, PortScope{Proto: "tcp", From: 22}))
	}
	lapsed := expiring(deep...)
	lapsed[2] = until(deep[2], listLapsed)
	inputs := []struct {
		name         string
		allow, block []listEntry
	}{
		{"four expiring levels", nil, expiring(deep[:4]...)},
		{"five expiring levels", nil, expiring(deep...)},
		{"five expiring levels on the allowlist", expiring(deep...), nil},
		{"five port-scoped levels", scopedDeep, nil},
		{"permanent entry among the first four", nil, permanentAt(2)},
		{"permanent entry after four", nil, permanentAt(4)},
		{"a lapsed level does not count", nil, lapsed},
		{"unparsable entry", nil, []listEntry{permanent("nope")}},
	}
	cases := make([]golden.Case, 0, len(inputs))
	for _, c := range inputs {
		in := nestingInput{listNow, append([]listEntry{}, c.allow...), append([]listEntry{}, c.block...)}
		var want nestingExpected
		if err := ValidateIPListNesting(allowEntries(in.Allow), blockEntries(in.Block), in.Now); err != nil {
			// The address named depends on map order; the kind of refusal does not.
			want.Error, _, _ = strings.Cut(err.Error(), ":")
		}
		cases = append(cases, golden.Case{Name: c.name, Input: in, Expected: want})
	}
	golden.Check(t, "firewall", "list_nesting", cases)
}
