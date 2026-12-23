//go:build linux

package ebpf

import (
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
)

// flowPolicy tells from the loaded maps whether the programs let the first
// packet of a connection pass: check_ip_lists, the geo check and the port
// policy of wafio_xdp.c for an inbound one, check_egress_ip and the port policy
// of wafio_tc.c for an outbound one. A test run of the programs would count hits
// and feed the scan and flood detection. Use it while LockFirewallWrites holds.
type flowPolicy struct {
	m        *Manager
	now      uint64
	open     bool // switched off or monitor mode: nothing is dropped
	geo      bool
	geoAllow bool   // geo allow mode
	since    uint64 // it spares connections from before; 0 on a table that is new since a start
	ports    PortPolicyConfig
}

// flowEnd is what a decision depends on: the remote address and the port the
// connection is opened to.
type flowEnd struct {
	remote netip.Addr
	port   uint16
	proto  uint8
	out    bool
}

func (m *Manager) newFlowPolicy() (*flowPolicy, error) {
	now, err := monotonicNow() // the programs' clock; ktimeNow moves with the wall clock
	if err != nil {
		return nil, fmt.Errorf("read the clock: %w", err)
	}
	p := &flowPolicy{m: m, now: now}
	var cfg GlobalConfig
	if err := m.configMap.Lookup(uint32(0), &cfg); err != nil {
		return nil, fmt.Errorf("read the firewall config: %w", err)
	}
	if err := m.portPolicyCfgMap.Lookup(uint32(0), &p.ports); err != nil {
		return nil, fmt.Errorf("read the port policy config: %w", err)
	}
	var geo GeoConfig
	found(m.geoConfigMap, uint32(0), &geo)
	p.open = cfg.Enabled == 0 || cfg.Mode == 1
	p.geo, p.geoAllow = cfg.EnableGeoblock != 0, geo.Mode == geoModeAllowValue
	if p.geoAllow && m.takenOver == m.conntrackMap {
		p.since = geo.AllowSinceNs
	}
	return p, nil
}

// found reports whether the map, which older objects may lack, holds the key.
func found(m *ebpf.Map, key, val any) bool { return m != nil && m.Lookup(key, val) == nil }

// admits reports whether the policy lets a connection with this key be opened.
func (p *flowPolicy) admits(k ConnKey, outbound bool) bool {
	if p.open {
		return true
	}
	ip := k.Src
	if outbound {
		ip = k.Dst
	}
	remote, _ := netip.AddrFromSlice(ip.ToIP())
	e := flowEnd{remote, ntohs(k.Dport), k.Proto, outbound}
	if outbound {
		return p.egress(e)
	}
	return p.ingress(e)
}

// spares reports whether only the country speaks against the client's connection
// k and geo allow mode lets it go on: the firewall accepted it before the mode
// was set. XDP also looks at how long it was quiet (geo_tracked_inbound).
func (p *flowPolicy) spares(k ConnKey, v ConnVal) bool {
	if !v.accepted() || v.FirstSeenNs >= p.since {
		return false
	}
	anywhere := *p
	anywhere.geo = false
	return anywhere.admits(k, false)
}

func (p *flowPolicy) ingress(e flowEnd) bool {
	switch p.lists(e) {
	case listPass:
		return true
	case listDrop:
		return false
	}
	return p.country(e) && p.portRule(e, PortDirIngress, p.ports.DefaultIngress)
}

func (p *flowPolicy) egress(e flowEnd) bool {
	// DHCP requests pass by an exemption of their own (tc_dhcp_client).
	if e.proto == protoUDP && (e.port == 67 || e.port == 547) {
		return true
	}
	var one uint32
	if e.proto == protoTCP && found(p.m.cpEndpointsMap, CPEndpointKeyFrom(netip.AddrPortFrom(e.remote, e.port)), &one) {
		return true
	}
	return !p.egressBlocked(e.remote) && p.portRule(e, PortDirEgress, p.ports.DefaultEgress)
}

func (p *flowPolicy) live(expiresNs uint64) bool { return expiresNs == 0 || expiresNs > p.now }

const (
	listNone = iota
	listPass
	listDrop
)

// lists is list_decision over the allowlist, the blocklist and the jail.
func (p *flowPolicy) lists(e flowEnd) int {
	allow := p.walk(true, e.remote, func(trie *ebpf.Map, key any) (uint32, bool, bool) {
		var v AllowVal
		ok := found(trie, key, &v)
		return v.PrefixLen, ok, p.live(v.ExpiresNs) && allowCovers(v, e)
	})
	block := p.walk(false, e.remote, func(trie *ebpf.Map, key any) (uint32, bool, bool) {
		var v BlockVal
		ok := found(trie, key, &v)
		return v.PrefixLen, ok, p.live(v.ExpiresNs)
	})
	var jail IPListVal
	jailed := found(p.m.jailMap, IPKeyFromIP(e.remote.AsSlice()), &jail) && p.live(jail.ExpiresNs)
	switch {
	case allow > 0:
		return listPass
	case block > 0 || jailed:
		return listDrop
	case allow == 0:
		return listPass
	case block == 0:
		return listDrop
	}
	return listNone
}

// walk is allow_walk and block_walk: the length of the longest prefix over a
// whose entry decides, -1 for none.
func (p *flowPolicy) walk(allow bool, a netip.Addr, read func(trie *ebpf.Map, key any) (plen uint32, ok, decides bool)) int {
	v4, v6 := p.m.listTries(allow)
	bits := a.BitLen()
	for n := 0; n < listWalkMax && bits >= 0; n++ {
		trie, key := trieKey(v4, v6, netip.PrefixFrom(a, bits))
		plen, ok, decides := read(trie, key)
		if !ok || int(plen) > bits {
			return -1
		}
		if decides {
			return int(plen)
		}
		bits = int(plen) - 1
	}
	return -1
}

// allowCovers is allow_decides without the expiry.
func allowCovers(v AllowVal, e flowEnd) bool {
	if v.Flags&AllowFlagAll != 0 {
		return true
	}
	for _, s := range v.Scopes[:min(int(v.NScopes), allowMaxScopes)] {
		if (s.Proto == protoAny || s.Proto == e.proto) && s.Lo != 0 && e.port >= s.Lo && e.port <= s.Hi {
			return true
		}
	}
	return false
}

// country is the geo check of both modes for a new connection.
func (p *flowPolicy) country(e flowEnd) bool {
	if !p.geo {
		return true
	}
	source := netip.PrefixFrom(e.remote, e.remote.BitLen())
	ranges, key := trieKey(p.m.geoCIDR4Map, p.m.geoCIDR6Map, source)
	var mark uint8
	found(ranges, key, &mark)
	if p.geoAllow {
		switch {
		case mark == geoCIDRAllowed:
			return true
		case !geoExempt(e.remote):
			return false
		case e.proto == protoTCP:
			return true
		case e.remote == netip.IPv4Unspecified():
			return e.port == 67 // a DHCP client
		}
		subnets, _ := trieKey(p.m.geoLocal4Map, p.m.geoLocal6Map, source)
		return found(subnets, key, &mark)
	}
	if mark == geoCIDRBlocked {
		return false
	}
	var of GeoVal
	var c GeoCountryVal
	return !found(p.m.geoipMap, IPKeyFromIP(e.remote.AsSlice()), &of) ||
		!found(p.m.geoBlockedMap, of.CountryCode, &c) || c.Blocked == 0
}

var (
	geoThisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	geoCGNAT       = netip.MustParsePrefix("100.64.0.0/10")
)

// geoExempt is geo_exempt_v4 and geo_exempt_v6: a source no GeoIP data has.
func geoExempt(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() ||
		geoThisNetwork.Contains(a) || geoCGNAT.Contains(a)
}

// portRule is match_port_rule and the default of the direction.
func (p *flowPolicy) portRule(e flowEnd, dir uint8, deny uint32) bool {
	if p.ports.Enabled == 0 {
		return true
	}
	for _, k := range [...]PortPolicyKey{
		{e.port, e.proto, dir}, {e.port, e.proto, PortDirBoth}, {e.port, protoAny, dir}, {e.port, protoAny, PortDirBoth},
	} {
		var v PortPolicyVal
		if found(p.m.portPolicyMap, k, &v) && p.live(v.ExpiresNs) {
			return v.Action != 1 // ACTION_DROP
		}
	}
	return deny != 1
}

// egressBlocked is check_egress_ip for a packet that answers nothing.
func (p *flowPolicy) egressBlocked(a netip.Addr) bool {
	family := "0.0.0.0/0"
	if a.Is6() {
		family = "::/0"
	}
	for _, k := range [...]IPKey{IPKeyFromIP(a.AsSlice()), IPKeyWildcard(family)} {
		var v IPListVal
		if found(p.m.egressBlocklistMap, k, &v) && p.live(v.ExpiresNs) {
			return true
		}
	}
	trie, key := trieKey(p.m.egressSubnetV4Map, p.m.egressSubnetV6Map, netip.PrefixFrom(a, a.BitLen()))
	var v SubnetVal
	return found(trie, key, &v) && p.live(v.ExpiresNs)
}
