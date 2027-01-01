//go:build linux

package ebpf

import (
	"fmt"
	"testing"
)

// A port rule that says log lets the packet through, also under Deny all. With the log of allowed packets
// on, the first packet of a connection leaves one event; the later ones and a rule that says allow leave none.
func TestKernelPortRuleLog(t *testing.T) {
	const syn, ack = 0x02, 0x10
	for _, one := range []bool{false, true} {
		for _, logging := range []bool{false, true} {
			t.Run(fmt.Sprintf("one flow table %v, log allowed %v", one, logging), func(t *testing.T) {
				pinToOneCPU(t)
				oneFlowTable = one
				t.Cleanup(func() { oneFlowTable = false })
				xdp, tc := packetPair(t)
				cfg := GlobalConfig{Enabled: 1, EnableConntrack: 1, LogBlocked: 1}
				if logging {
					cfg.LogAllowed = 1
				}
				putPacketMap(t, xdp, mapConfig, uint32(0), cfg)
				putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), denyBoth(otherDeny, otherDeny))
				rule := func(port uint16, action uint32) {
					putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: port, Direction: PortDirBoth}, PortPolicyVal{Action: action})
				}
				rule(8080, 2)
				rule(8081, 0)
				drain := newEventDrain(t, xdp)
				in := func(p []byte) bool { return runPacket(t, xdp, p) == xdpPas }
				out := func(p []byte) bool { return runTC(t, tc, p) == tcOK }
				for _, step := range []struct {
					name   string
					pass   func([]byte) bool
					packet []byte
					first  bool
				}{
					{"SYN in", in, tcp4(remote, local, 50001, 8080, syn), true},
					{"ACK in", in, tcp4(remote, local, 50001, 8080, ack), false},
					{"IPv6 SYN in", in, tcp6(remote6, local6, 50001, 8080, syn), true},
					{"UDP in", in, udp4(remote, local, 50002, 8080), true},
					{"same UDP flow in", in, udp4(remote, local, 50002, 8080), false},
					{"SYN in, allow", in, tcp4(remote, local, 50003, 8081, syn), false},
					{"SYN out", out, tcp4(local, remote, 50004, 8080, syn), true},
					{"ACK out", out, tcp4(local, remote, 50004, 8080, ack), false},
					{"IPv6 SYN out", out, tcp6(local6, remote6, 50004, 8080, syn), true},
					{"UDP out", out, udp4(local, remote, 50005, 8080), true},
					{"same UDP flow out", out, udp4(local, remote, 50005, 8080), false},
					{"SYN out, allow", out, tcp4(local, remote, 50006, 8081, syn), false},
				} {
					if !step.pass(step.packet) {
						t.Errorf("%s: dropped", step.name)
					}
					evs := drain.events()
					if !logging || !step.first {
						if len(evs) != 0 {
							t.Errorf("%s: %d events, want none: %+v", step.name, len(evs), evs)
						}
						continue
					}
					if len(evs) != 1 {
						t.Errorf("%s: %d events, want 1", step.name, len(evs))
						continue
					}
					if e := evs[0]; actionString(e.Action) != "log" || e.Reason != EventReasonPortPolicy {
						t.Errorf("%s: event %+v", step.name, e)
					}
				}
				if got := metricSum(t, xdp, func(m MetricsVal) uint64 { return m.PortPolicyDrops }); got != 0 {
					t.Errorf("counted %d drops, want 0", got)
				}
			})
		}
	}
}

// The event of a log rule stands for a connection that got in: a packet over the rate limit leaves only the
// event of the limit. Under SYN pressure there is no event: a flood would fill the ring with them, and the shared
// table takes no new UDP flow, so every packet would count as first.
func TestKernelPortRuleLogUnderLoad(t *testing.T) {
	const syn = 0x02
	pinToOneCPU(t)
	oneFlowTable = true
	t.Cleanup(func() { oneFlowTable = false })
	xdp, _ := packetPair(t)
	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1, EnableRatelimit: 1, LogBlocked: 1, LogAllowed: 1})
	putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), denyBoth(otherDeny, otherDeny))
	putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: 8080, Direction: PortDirBoth}, PortPolicyVal{Action: 2})
	putPacketMap(t, xdp, mapRateConfig, uint32(0), RateConfig{WindowNs: 10_000_000_000, MaxPPS: 1, Action: 1})
	drain := newEventDrain(t, xdp)
	dropped := 0
	for port := uint16(50001); port < 50020; port++ {
		passed := runPacket(t, xdp, tcp4(remote, local, port, 8080, syn)) == xdpPas
		evs := drain.events()
		if len(evs) != 1 {
			t.Fatalf("SYN from port %d (passed %v): %d events, want 1: %+v", port, passed, len(evs), evs)
		}
		if want := map[bool]uint8{true: EventReasonPortPolicy, false: EventReasonRateLimitPPS}[passed]; evs[0].Reason != want {
			t.Errorf("SYN from port %d (passed %v): event %+v", port, passed, evs[0])
		}
		if !passed {
			dropped++
		}
	}
	if dropped == 0 {
		t.Error("the rate limit dropped nothing")
	}

	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1, LogBlocked: 1, LogAllowed: 1})
	setSynPressure(t, xdp)
	drain.events()
	for i := range 3 {
		if runPacket(t, xdp, udp4(remote, local, 50002, 8080)) != xdpPas {
			t.Fatalf("UDP packet %d: dropped", i)
		}
	}
	if evs := drain.events(); len(evs) != 0 {
		t.Errorf("UDP under SYN pressure: %d events, want none", len(evs))
	}
	for _, pkt := range [][]byte{tcp4(remote, local, 50003, 8080, syn), tcp6(remote6, local6, 50003, 8080, syn)} {
		runPacket(t, xdp, pkt)
	}
	for _, ev := range drain.events() {
		if ev.Reason == EventReasonPortPolicy {
			t.Errorf("SYN under SYN pressure: event %+v", ev)
		}
	}
}

// A packet over the byte limit is reported with that limit; one over the packet limit, or over both, with the packet
// limit. The mode does not change the reason.
func TestKernelRateLimitReason(t *testing.T) {
	for _, tc := range []struct {
		name   string
		limits RateConfig
		mode   uint32
		action string
		reason uint8
	}{
		{"bytes", RateConfig{MaxBPS: 100, Action: 1}, 0, "drop", EventReasonRateLimitBPS},
		{"packets", RateConfig{MaxPPS: 1, Action: 1}, 0, "drop", EventReasonRateLimitPPS},
		{"both", RateConfig{MaxPPS: 1, MaxBPS: 1, Action: 1}, 0, "drop", EventReasonRateLimitPPS},
		{"bytes, monitor", RateConfig{MaxBPS: 100, Action: 1}, 1, "would_drop", EventReasonRateLimitBPS},
		{"bytes, log only", RateConfig{MaxBPS: 100, Action: 2}, 0, "log", EventReasonRateLimitBPS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinToOneCPU(t)
			xdp, _ := packetPair(t)
			putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1, EnableRatelimit: 1, LogBlocked: 1, Mode: tc.mode})
			tc.limits.WindowNs = 1_000_000_000
			putPacketMap(t, xdp, mapRateConfig, uint32(0), tc.limits)
			drain := newEventDrain(t, xdp)
			var last []PerfEventData
			for port := uint16(50001); port < 50041; port++ {
				runPacket(t, xdp, udp4(remote, local, port, 8080))
				if evs := drain.events(); len(evs) > 0 {
					last = evs
				}
			}
			if len(last) == 0 {
				t.Fatal("no event for packets over the limit")
			}
			if e := last[0]; actionString(e.Action) != tc.action || e.Reason != tc.reason {
				t.Errorf("event action %s reason %s, want %s %s", actionString(e.Action), eventReasonString(e.Reason), tc.action, eventReasonString(tc.reason))
			}
		})
	}
}
