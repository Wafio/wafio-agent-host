//go:build linux

package ebpf

import (
	"math/rand/v2"
	"net/netip"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// flowPolicyManager is a Manager over every map that flowPolicy reads.
func flowPolicyManager(t *testing.T, xdp, tc *cebpf.Collection) *Manager {
	t.Helper()
	m, _ := bareManager(t, MapSizes{}, xdp, tc)
	m.configMap, m.portPolicyMap, m.portPolicyCfgMap = xdp.Maps[mapConfig], xdp.Maps[mapPortPolicy], xdp.Maps[mapPortPolicyConfig]
	m.allow4Map, m.allow6Map, m.block4Map, m.block6Map = xdp.Maps[mapAllow4], xdp.Maps[mapAllow6], xdp.Maps[mapBlock4], xdp.Maps[mapBlock6]
	m.geoCIDR4Map, m.geoCIDR6Map, m.geoConfigMap = xdp.Maps[mapGeoCIDR4], xdp.Maps[mapGeoCIDR6], xdp.Maps[mapGeoConfig]
	m.geoLocal4Map, m.geoLocal6Map, m.geoBlockedMap = xdp.Maps[mapGeoLocal4], xdp.Maps[mapGeoLocal6], xdp.Maps[mapGeoBlocked]
	m.cpEndpointsMap = xdp.Maps[mapCPEndpoints]
	m.egressSubnetV4Map, m.egressSubnetV6Map = tc.Maps[mapEgressSubnetV4], tc.Maps[mapEgressSubnetV6]
	return m
}

// flowPolicy and the programs decide alike about the first packet of a
// connection, for policies, addresses and ports drawn at random.
func TestKernelFlowPolicyMatchesPrograms(t *testing.T) {
	xdp, tc := packetPair(t)
	m := flowPolicyManager(t, xdp, tc)
	rng := rand.New(rand.NewPCG(20, 26))
	one := func(n int) bool { return rng.IntN(n) == 0 }

	addrs := map[bool][]netip.Addr{}
	for _, s := range []string{
		"198.51.100.10", "198.51.100.77", "198.51.7.7", "203.0.113.9", "10.1.2.3", "100.64.1.1", "169.254.9.9", "0.0.0.0", "224.0.0.5",
		"2001:db8::10", "2001:db8::77", "2001:db8:7::7", "2620:fe::9", "fd00::3", "fe80::9", "ff02::5",
	} {
		a := netip.MustParseAddr(s)
		addrs[a.Is6()] = append(addrs[a.Is6()], a)
	}
	addr := func(v6 bool) netip.Addr { return addrs[v6][rng.IntN(len(addrs[v6]))] }
	prefix := func(v6 bool) netip.Prefix {
		a := addr(v6)
		bits := []int{0, 8, 14, 16, 22, 24, 28, 30, 32}
		if v6 {
			bits = []int{0, 10, 16, 32, 48, 64, 112, 120, 128}
		}
		return netip.PrefixFrom(a, bits[rng.IntN(len(bits))]).Masked()
	}
	ports := []uint16{22, 53, 80, 443, 8080}
	port := func() uint16 { return ports[rng.IntN(len(ports))] }
	protos := []uint8{protoTCP, protoUDP}

	var written []func()
	put := func(mp *cebpf.Map, key, val any) {
		t.Helper()
		if err := mp.Put(key, val); err != nil {
			t.Fatalf("%s: %v", mp, err)
		}
		written = append(written, func() { _ = mp.Delete(key) })
	}
	expiry := func() uint64 {
		switch now := monoNow(t); rng.IntN(4) {
		case 0:
			return now - 1e9 // the clock of the manager can be some microseconds behind
		case 1:
			return now + 3600e9
		}
		return 0
	}
	setPolicy := func() {
		cfg := GlobalConfig{Enabled: 1, EnableConntrack: 1, EnableGeoblock: uint32(rng.IntN(2))}
		if one(20) {
			cfg.Mode = 1
		}
		if one(20) {
			cfg.Enabled = 0
		}
		put(m.configMap, uint32(0), cfg)
		put(m.portPolicyCfgMap, uint32(0), PortPolicyConfig{Enabled: uint32(min(rng.IntN(4), 1)),
			DefaultIngress: uint32(rng.IntN(2)), DefaultEgress: uint32(rng.IntN(2))})
		put(m.geoConfigMap, uint32(0), GeoConfig{Mode: uint32(rng.IntN(2)), AllowSinceNs: monoNow(t)})
		for range rng.IntN(8) {
			put(m.portPolicyMap, PortPolicyKey{Port: port(), Proto: []uint8{protoAny, protoTCP, protoUDP}[rng.IntN(3)], Direction: uint8(rng.IntN(3))},
				PortPolicyVal{Action: uint32(rng.IntN(3)), ExpiresNs: expiry()})
		}
		for _, v6 := range []bool{false, true} {
			for range rng.IntN(5) {
				p := prefix(v6)
				v := AllowVal{ExpiresNs: expiry(), PrefixLen: uint32(p.Bits()), Flags: AllowFlagAll}
				if p.Bits() > 0 && one(2) {
					v.Flags, v.NScopes = 0, 2
					lo := port()
					v.Scopes[0] = AllowScope{Lo: lo, Hi: lo + uint16(rng.IntN(40)), Proto: protos[rng.IntN(2)]}
					v.Scopes[1] = AllowScope{Lo: port(), Hi: port()}
				}
				trie, key := trieKey(m.allow4Map, m.allow6Map, p)
				put(trie, key, v)
			}
			for range rng.IntN(5) {
				p := prefix(v6)
				trie, key := trieKey(m.block4Map, m.block6Map, p)
				put(trie, key, BlockVal{ExpiresNs: expiry(), PrefixLen: uint32(p.Bits())})
			}
			for range rng.IntN(4) {
				trie, key := trieKey(m.geoCIDR4Map, m.geoCIDR6Map, prefix(v6))
				put(trie, key, uint8(1+rng.IntN(2)))
			}
			if one(2) {
				trie, key := trieKey(m.geoLocal4Map, m.geoLocal6Map, prefix(v6))
				put(trie, key, uint8(1))
			}
			if one(3) {
				put(m.jailMap, IPKeyFromIP(addr(v6).AsSlice()), IPListVal{ExpiresNs: expiry()})
			}
			if one(3) {
				put(m.geoipMap, IPKeyFromIP(addr(v6).AsSlice()), GeoVal{CountryCode: PackCountry('X', 'X')})
			}
			if one(3) {
				put(m.egressBlocklistMap, IPKeyFromIP(addr(v6).AsSlice()), IPListVal{ExpiresNs: expiry()})
			}
			if one(5) {
				family := IPKeyWildcard("0.0.0.0/0")
				if v6 {
					family = IPKeyWildcard("::/0")
				}
				put(m.egressBlocklistMap, family, IPListVal{ExpiresNs: expiry()})
			}
			for range rng.IntN(3) {
				trie, key := trieKey(m.egressSubnetV4Map, m.egressSubnetV6Map, prefix(v6))
				put(trie, key, SubnetVal{ExpiresNs: expiry()})
			}
			if one(3) {
				put(m.cpEndpointsMap, CPEndpointKeyFrom(netip.AddrPortFrom(addr(v6), port())), uint32(1))
			}
		}
		put(m.geoBlockedMap, PackCountry('X', 'X'), GeoCountryVal{Blocked: uint8(rng.IntN(2))})
	}

	seen := map[flowEnd]map[bool]int{}
	for round := range 400 {
		setPolicy()
		policy, err := m.newFlowPolicy()
		if err != nil {
			t.Fatal(err)
		}
		for i := range 60 {
			fam := adoptFamilies[rng.IntN(2)]
			far, dport, proto, out := addr(fam.network == "tcp6").String(), port(), protos[rng.IntN(2)], one(2)
			near, sport := fam.local, uint16(20000+round*60+i)
			src, dst := far, near
			if out {
				src, dst = near, far
			}
			pkt := fam.pkt(src, dst, sport, dport, 0x02)
			if fam.network == "tcp6" {
				pkt[20] = proto
			} else {
				pkt[23] = proto
			}
			key := connKey4(src, dst, sport, dport)
			key.Proto = proto
			var passes bool
			if out {
				passes = runTC(t, tc, pkt) == tcOK
			} else {
				passes = runPacket(t, xdp, pkt) == xdpPas
			}
			_ = m.conntrackMap.Delete(key)
			if got := policy.admits(key, out); got != passes {
				t.Fatalf("round %d: %s proto %d port %d outbound %v: admitted %v, the program passes it %v", round, far, proto, dport, out, got, passes)
			}
			kind := flowEnd{proto: proto, out: out}
			if seen[kind] == nil {
				seen[kind] = map[bool]int{}
			}
			seen[kind][passes]++
		}
		for _, undo := range written {
			undo()
		}
		written = nil
	}
	for kind, n := range seen {
		if n[true] < 1000 || n[false] < 1000 {
			t.Errorf("proto %d outbound %v: %d passed and %d dropped, too few to compare", kind.proto, kind.out, n[true], n[false])
		}
	}
}
