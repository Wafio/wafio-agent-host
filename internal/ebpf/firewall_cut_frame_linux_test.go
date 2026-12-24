//go:build linux

package ebpf

import (
	"encoding/binary"
	"fmt"
	"testing"
)

// farPorts is a frame whose ports lie behind an IPv6 destination options
// header of optLen bytes.
func farPorts(p []byte, optLen int) []byte {
	out := append([]byte(nil), p[:54]...)
	opt := make([]byte, optLen)
	opt[0], opt[1] = p[20], byte(optLen/8-1)
	for i := 2; i < optLen; { // PadN options
		n := min(optLen-i, 257)
		opt[i], opt[i+1] = 1, byte(n-2)
		i += n
	}
	out[20] = 60
	out = append(append(out, opt...), p[54:]...)
	binary.BigEndian.PutUint16(out[18:20], uint16(len(out)-54))
	return out
}

// XDP cannot read ports that lie past its first buffer. It passes the frame
// and TC ingress, which has the whole packet, applies the port policy.
func TestKernelPortsPastTheBufferMeetPolicy(t *testing.T) {
	const optLen = 1400
	const denied, allowed = 8080, 443
	for _, defaultDeny := range []bool{true, false} {
		t.Run(fmt.Sprintf("default-deny=%v", defaultDeny), func(t *testing.T) {
			xdp, tc := packetPair(t)
			cfg := PortPolicyConfig{Enabled: 1}
			if defaultDeny {
				cfg.DefaultIngress = 1
				putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: allowed, Proto: 6}, PortPolicyVal{})
			} else {
				putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: denied, Proto: 0}, PortPolicyVal{Action: 1})
			}
			putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), cfg)
			// deliver runs the frame through XDP, cut before the ports, and
			// then whole through TC ingress.
			deliver := func(p []byte) uint32 {
				t.Helper()
				if got := runPacket(t, xdp, p[:54+optLen+4]); got != xdpPas {
					t.Fatalf("cut frame: XDP verdict %d, want pass", got)
				}
				return runTCIngress(t, tc, p)
			}
			for _, mode := range []uint32{0, 1} {
				putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1, Mode: mode})
				blocked := uint32(tcShot)
				if mode == 1 {
					blocked = tcOK
				}
				if got := deliver(farPorts(tcp6(remote6, local6, 40000, denied, 0x02), optLen)); got != blocked {
					t.Errorf("monitor=%d: denied TCP port: verdict %d, want %d", mode, got, blocked)
				}
				if got := deliver(farPorts(udp6n(remote6, local6, 40000, denied, 0), optLen)); got != blocked {
					t.Errorf("monitor=%d: denied UDP port: verdict %d, want %d", mode, got, blocked)
				}
				if got := deliver(farPorts(tcp6(remote6, local6, 40000, allowed, 0x02), optLen)); got != tcOK {
					t.Errorf("monitor=%d: allowed TCP port: verdict %d", mode, got)
				}
			}
			if !defaultDeny {
				return
			}
			putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
			// The answer to a flow this host opened passes.
			putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: 53, Proto: 17, Direction: PortDirEgress}, PortPolicyVal{})
			if got := runTC(t, tc, udp6n(local6, remote6, 41000, 53, 0)); got != tcOK {
				t.Fatalf("query: verdict %d", got)
			}
			if got := deliver(farPorts(udp6n(remote6, local6, 53, 41000, 0), optLen)); got != tcOK {
				t.Errorf("answer of a host flow: verdict %d", got)
			}
			// A source XDP let in with its ports read, an allowlisted one for
			// example, is not judged again.
			other := farPorts(tcp6("2001:db8:7::9", local6, 40000, denied, 0x02), optLen)
			if got := runTCIngress(t, tc, other); got != tcOK {
				t.Errorf("frame XDP decided: verdict %d", got)
			}
		})
	}
}
