//go:build linux

package ebpf

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Protocols without ports under a default deny (OTHER_PROTO_* in
// wafio_common.h), and TCP and UDP packets with port 0.

const (
	otherAllow     uint32 = 0
	otherEssential uint32 = 1
	otherDeny      uint32 = 2
)

// denyBoth is a default deny in both directions with one mode for the other
// protocols.
func denyBoth(ingress, egress uint32) PortPolicyConfig {
	return PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: 1, Pad: ingress | egress<<8}
}

// ip4 builds an IPv4 packet of any protocol with an 8-byte body.
func ip4(src, dst string, proto, b0, b1 byte) []byte {
	p := icmp4(src, dst, b0)
	p[23], p[35] = proto, b1
	return p
}

// ip6 builds an IPv6 packet of any protocol with a 24-byte body.
func ip6(src, dst string, proto, b0, hopLimit byte) []byte {
	p := icmp6(src, dst, b0, hopLimit)
	p[20] = proto
	return p
}

func TestKernelOtherProtocolsUnderDefaultDeny(t *testing.T) {
	const pass, essential, never = "every mode", "allow and essential", "allow only"
	type row struct {
		name string
		v6   bool
		pkt  func(src, dst string) []byte
		in   string // the modes that pass it inbound
		out  string // and outbound
	}
	var rows []row
	add := func(name string, v6 bool, pkt func(src, dst string) []byte, in, out string) {
		rows = append(rows, row{name, v6, pkt, in, out})
	}
	v4 := func(proto, b0, b1 byte) func(src, dst string) []byte {
		return func(src, dst string) []byte { return ip4(src, dst, proto, b0, b1) }
	}
	v6 := func(proto, b0, hop byte) func(src, dst string) []byte {
		return func(src, dst string) []byte { return ip6(src, dst, proto, b0, hop) }
	}
	add("icmp fragmentation needed", false, v4(1, 3, 4), pass, pass)
	add("icmp port unreachable", false, v4(1, 3, 3), essential, essential)
	add("icmp time exceeded", false, v4(1, 11, 0), essential, essential)
	add("icmp parameter problem", false, v4(1, 12, 0), essential, essential)
	add("icmp echo reply", false, v4(1, 0, 0), essential, essential)
	add("icmp echo request", false, v4(1, 8, 0), essential, never)
	add("icmp redirect", false, v4(1, 5, 1), never, never)
	add("icmp timestamp", false, v4(1, 13, 0), never, never)
	add("igmp", false, v4(2, 0x16, 0), never, never)
	add("gre", false, v4(47, 0, 0), never, never)
	add("esp", false, v4(50, 1, 2), never, never)
	add("sctp", false, v4(132, 1, 2), never, never)
	add("udp-lite", false, v4(136, 1, 2), never, never)
	add("vrrp", false, v4(112, 0x21, 1), never, never)
	add("icmpv6 packet too big", true, v6(58, 2, 64), pass, pass)
	add("icmpv6 destination unreachable", true, v6(58, 1, 64), essential, essential)
	add("icmpv6 time exceeded", true, v6(58, 3, 64), essential, essential)
	add("icmpv6 parameter problem", true, v6(58, 4, 64), essential, essential)
	add("icmpv6 echo reply", true, v6(58, 129, 64), essential, essential)
	add("icmpv6 echo request", true, v6(58, 128, 64), essential, never)
	add("mld query", true, v6(58, 130, 1), pass, pass)
	add("mld report", true, v6(58, 143, 1), pass, pass)
	add("mld query from off link", true, v6(58, 130, 60), never, never)
	add("inverse neighbour solicitation", true, v6(58, 141, 255), essential, essential)
	add("multicast router advertisement", true, v6(58, 151, 1), essential, essential)
	// The answer to a neighbour goes to its global address.
	add("neighbour solicitation", true, v6(58, 135, 255), pass, pass)
	add("neighbour advertisement", true, v6(58, 136, 255), pass, pass)
	add("router advertisement", true, v6(58, 134, 255), pass, pass)
	add("neighbour solicitation from off link", true, v6(58, 135, 64), never, never)
	add("neighbour advertisement from off link", true, v6(58, 136, 254), never, never)
	add("node information query", true, v6(58, 139, 64), never, never)
	add("esp over ipv6", true, v6(50, 1, 64), never, never)

	xdp, tc := packetPair(t)
	if xdp.Maps["wafio_other_proto"] == nil || tc.Maps["wafio_other_proto"] == nil {
		t.Error("an object has no wafio_other_proto map: the agent would take it for one that ignores the mode")
	}
	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
	want := func(modes string, mode uint32) bool {
		return modes == pass || mode == otherAllow || mode > otherDeny || (modes == essential && mode == otherEssential)
	}
	for _, mode := range []uint32{otherAllow, otherEssential, otherDeny, 3, 255} {
		putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), denyBoth(mode, mode))
		for _, r := range rows {
			rem, loc := remote, local
			if r.v6 {
				rem, loc = remote6, local6
			}
			if got := runPacket(t, xdp, r.pkt(rem, loc)); (got == xdpPas) != want(r.in, mode) {
				t.Errorf("mode %d: %s inbound: verdict %d, passes in %s", mode, r.name, got, r.in)
			}
			if got := runTC(t, tc, r.pkt(loc, rem)); (got == tcOK) != want(r.out, mode) {
				t.Errorf("mode %d: %s outbound: verdict %d, passes in %s", mode, r.name, got, r.out)
			}
		}
		// Neighbour discovery on the link never meets the setting.
		if got := runPacket(t, xdp, icmp6("fe80::1", "fe80::2", 135, 255)); got != xdpPas {
			t.Errorf("mode %d: neighbour solicitation inbound: verdict %d", mode, got)
		}
		if got := runTC(t, tc, icmp6("fe80::2", "ff02::1:ff00:1", 135, 255)); got != tcOK {
			t.Errorf("mode %d: neighbour solicitation outbound: verdict %d", mode, got)
		}
		// TCP and UDP port 0 is no port a rule can name.
		for _, p := range [][]byte{tcp4(remote, local, 40000, 0, 0x02), udp4(remote, local, 40000, 0)} {
			if got := runPacket(t, xdp, p); got != xdpDrp {
				t.Errorf("mode %d: protocol %d port 0 inbound: verdict %d, want drop", mode, p[23], got)
			}
		}
		for _, p := range [][]byte{tcp4(local, remote, 40000, 0, 0x02), udp4(local, remote, 40000, 0)} {
			if got := runTC(t, tc, p); got != tcShot {
				t.Errorf("mode %d: protocol %d port 0 outbound: verdict %d, want drop", mode, p[23], got)
			}
		}
	}

	// Without a default deny the setting has no effect.
	putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, Pad: otherDeny | otherDeny<<8})
	if got := runPacket(t, xdp, ip4(remote, local, 47, 0, 0)); got != xdpPas {
		t.Errorf("default allow: gre inbound: verdict %d", got)
	}
	if got := runTC(t, tc, ip4(local, remote, 47, 0, 0)); got != tcOK {
		t.Errorf("default allow: gre outbound: verdict %d", got)
	}
}

// A port rule with port 0 and a protocol number allows the protocol, for its
// direction only, in every mode.
func TestKernelProtocolRules(t *testing.T) {
	const gre, esp = 47, 50
	for _, mode := range []uint32{otherEssential, otherDeny} {
		xdp, tc := packetPair(t)
		putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
		putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), denyBoth(mode, mode))
		putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Proto: gre, Direction: PortDirBoth}, PortPolicyVal{})
		putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Proto: 1, Direction: PortDirEgress}, PortPolicyVal{})
		for _, c := range []struct {
			name    string
			in      bool
			p       []byte
			allowed bool
		}{
			{"gre inbound", true, ip4(remote, local, gre, 0, 0), true},
			{"gre outbound", false, ip4(local, remote, gre, 0, 0), true},
			{"esp inbound", true, ip4(remote, local, esp, 0, 0), false},
			{"esp outbound", false, ip4(local, remote, esp, 0, 0), false},
			{"ping outbound", false, ip4(local, remote, 1, 8, 0), true},
			{"icmp redirect inbound", true, ip4(remote, local, 1, 5, 0), false},
		} {
			var passed bool
			if c.in {
				passed = runPacket(t, xdp, c.p) == xdpPas
			} else {
				passed = runTC(t, tc, c.p) == tcOK
			}
			if passed != c.allowed {
				t.Errorf("mode %d: %s passed=%v, want %v", mode, c.name, passed, c.allowed)
			}
		}
	}
}

// Under "essential" the answers to a flow without ports pass in both
// directions, for the peer and the protocol of that flow only. Under "deny"
// they need a rule.
func TestKernelOtherProtocolAnswers(t *testing.T) {
	const esp, sctp = 50, 132
	for _, mode := range []uint32{otherEssential, otherDeny} {
		answered := mode == otherEssential
		xdp, tc := packetPair(t)
		putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
		putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), denyBoth(mode, mode))
		putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Proto: esp, Direction: PortDirEgress}, PortPolicyVal{})
		putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Proto: sctp, Direction: PortDirIngress}, PortPolicyVal{})

		if got := runPacket(t, xdp, ip4(remote, local, esp, 0, 0)); got != xdpDrp {
			t.Errorf("mode %d: esp before the host sent any: verdict %d", mode, got)
		}
		if got := runTC(t, tc, ip4(local, remote, esp, 0, 0)); got != tcOK {
			t.Errorf("mode %d: allowed esp outbound: verdict %d", mode, got)
		}
		if got := runPacket(t, xdp, ip4(remote, local, esp, 0, 0)); (got == xdpPas) != answered {
			t.Errorf("mode %d: esp answer: verdict %d", mode, got)
		}
		if got := runPacket(t, xdp, ip4("203.0.113.9", local, esp, 0, 0)); got != xdpDrp {
			t.Errorf("mode %d: esp of another peer: verdict %d", mode, got)
		}
		if got := runPacket(t, xdp, ip4(remote, local, 47, 0, 0)); got != xdpDrp {
			t.Errorf("mode %d: another protocol of the peer: verdict %d", mode, got)
		}

		if got := runTC(t, tc, ip4(local, remote, sctp, 0, 0)); got != tcShot {
			t.Errorf("mode %d: sctp before the peer sent any: verdict %d", mode, got)
		}
		if got := runPacket(t, xdp, ip4(remote, local, sctp, 0, 0)); got != xdpPas {
			t.Errorf("mode %d: allowed sctp inbound: verdict %d", mode, got)
		}
		if got := runTC(t, tc, ip4(local, remote, sctp, 0, 0)); (got == tcOK) != answered {
			t.Errorf("mode %d: sctp answer: verdict %d", mode, got)
		}
	}
}

// A dropped packet gives an event with the protocol, the ICMP type and the
// reason. Monitor mode passes it and says would-drop.
func TestKernelOtherProtocolEvents(t *testing.T) {
	for _, monitor := range []bool{false, true} {
		t.Run(fmt.Sprintf("monitor=%v", monitor), func(t *testing.T) {
			pinToOneCPU(t)
			xdp, tc := packetPair(t)
			cfg := GlobalConfig{Enabled: 1, EnableConntrack: 1, LogBlocked: 1}
			action, xdpWant, tcWant := "drop", uint32(xdpDrp), uint32(tcShot)
			if monitor {
				cfg.Mode, action, xdpWant, tcWant = 1, "would_drop", xdpPas, tcOK
			}
			putPacketMap(t, xdp, mapConfig, uint32(0), cfg)
			putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), denyBoth(otherDeny, otherDeny))
			drain := newEventDrain(t, xdp)
			check := func(name string, got, want uint32, src string, proto, icmpType uint8) {
				t.Helper()
				if got != want {
					t.Errorf("%s: verdict %d, want %d", name, got, want)
				}
				evs := drain.events()
				if len(evs) != 1 {
					t.Fatalf("%s: %d events, want 1", name, len(evs))
				}
				e := evs[0]
				if e.Reason != EventReasonPortPolicy || e.Proto != proto || e.TCPFlags != icmpType ||
					actionString(e.Action) != action || e.SrcIP.ToIP().String() != src {
					t.Errorf("%s: event %+v", name, e)
				}
			}
			check("ping in", runPacket(t, xdp, ip4(remote, local, 1, 8, 0)), xdpWant, remote, 1, 8)
			check("ping6 in", runPacket(t, xdp, ip6(remote6, local6, 58, 128, 64)), xdpWant, remote6, 58, 128)
			check("gre in", runPacket(t, xdp, ip4(remote, local, 47, 0, 0)), xdpWant, remote, 47, 0)
			check("ping out", runTC(t, tc, ip4(local, remote, 1, 8, 0)), tcWant, local, 1, 8)
			check("ping6 out", runTC(t, tc, ip6(local6, remote6, 58, 128, 64)), tcWant, local6, 58, 128)
			check("esp out", runTC(t, tc, ip4(local, remote, 50, 7, 0)), tcWant, local, 50, 0)
			counted := func(m MetricsVal) uint64 { return m.PortPolicyDrops }
			if monitor {
				counted = func(m MetricsVal) uint64 { return m.WouldDropPackets }
			}
			if got := metricSum(t, xdp, counted); got != 6 {
				t.Errorf("counted %d packets, want 6", got)
			}
		})
	}
}

// The manager writes the mode and the protocol rules of a policy and reads them back. A
// policy without the mode, as an older control plane sends it, passes every protocol
// without ports.
func TestKernelOtherProtocolsPolicy(t *testing.T) {
	xdp, tc := packetPair(t)
	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
	m := &Manager{xdpColl: xdp, tcColl: tc, portPolicyMap: xdp.Maps[mapPortPolicy], portPolicyCfgMap: xdp.Maps[mapPortPolicyConfig],
		tcEgressLink: struct{ link.Link }{}, log: log.New(io.Discard, "", 0)}
	if !m.OtherProtocolsSupported() || (&Manager{xdpColl: xdp, tcColl: &ebpf.Collection{}}).OtherProtocolsSupported() {
		t.Error("support does not follow the marker of both objects")
	}
	in, out := ip4(remote, local, 50, 1, 2), ip4(local, remote, 50, 1, 2)
	for _, step := range []struct {
		state           string
		ingress, egress string
		rules           []PortPolicyAPI
		in, out         bool
	}{
		{`{"enabled":true,"default_ingress":"deny","default_egress":"deny"}`, "", "", nil, true, true},
		{`{"enabled":true,"default_ingress":"deny","default_egress":"deny","other_protocols_ingress":"essential","other_protocols_egress":"allow"}`, "essential", "", nil, false, true},
		{`{"enabled":true,"default_ingress":"deny","default_egress":"deny","other_protocols_ingress":"allow","other_protocols_egress":"deny"}`, "", "deny", nil, true, false},
		{`{"enabled":true,"default_ingress":"deny","default_egress":"deny","other_protocols_ingress":"deny","other_protocols_egress":"deny"}`, "deny", "deny",
			[]PortPolicyAPI{{Proto: "50", Direction: "egress", Action: "allow"}}, false, true},
		{`{"enabled":true,"default_ingress":"deny","default_egress":"deny"}`, "", "", nil, true, true},
	} {
		var cfg PortPolicyConfigAPI
		if err := json.Unmarshal([]byte(step.state), &cfg); err != nil {
			t.Fatal(err)
		}
		if err := m.ReplacePortPolicies(step.rules); err != nil {
			t.Fatal(err)
		}
		if err := m.UpdatePortPolicyConfig(cfg); err != nil {
			t.Fatal(err)
		}
		got, err := m.GetPortPolicyConfig()
		if err != nil || got.OtherProtocolsIngress != step.ingress || got.OtherProtocolsEgress != step.egress {
			t.Errorf("%s: read back %+v, %v", step.state, got, err)
		}
		rules, err := m.ListPortPolicies(10)
		if err != nil || len(rules) != len(step.rules) || len(rules) == 1 && (rules[0].Port != 0 || rules[0].Proto != "esp") {
			t.Errorf("%s: rules %+v, %v", step.state, rules, err)
		}
		if passed := runPacket(t, xdp, in) == xdpPas; passed != step.in {
			t.Errorf("%s: esp inbound passed=%v", step.state, passed)
		}
		if passed := runTC(t, tc, out) == tcOK; passed != step.out {
			t.Errorf("%s: esp outbound passed=%v", step.state, passed)
		}
	}
}
