//go:build linux

package ebpf

import (
	"encoding/binary"
	"fmt"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// oneFlowTable makes the test collections load as an agent does that does not
// know wafio_conntrack_in.
var oneFlowTable bool

// udpPolicy denies both directions but for a UDP service on 5353 and queries to
// port 53.
func udpPolicy(t *testing.T, c *cebpf.Collection) {
	t.Helper()
	putPacketMap(t, c, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
	putPacketMap(t, c, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: 1})
	putPacketMap(t, c, mapPortPolicy, PortPolicyKey{Port: 5353, Proto: protoUDP, Direction: PortDirIngress}, PortPolicyVal{})
	putPacketMap(t, c, mapPortPolicy, PortPolicyKey{Port: 53, Proto: protoUDP, Direction: PortDirEgress}, PortPolicyVal{})
}

// The host's own UDP flows keep their entries, so their answers pass, however
// many packets of clients come in, whole ones and ones whose ports XDP cannot
// read.
func TestKernelInboundUDPKeepsHostFlows(t *testing.T) {
	const size = 16384
	for _, kind := range []string{"requests", "cut frames"} {
		t.Run(kind, func(t *testing.T) {
			xdp, tc := packetPairSized(t, MapSizes{Entries: map[string]uint32{mapConntrack: size, mapConntrackIn: size}})
			udpPolicy(t, xdp)
			const flows = 100
			for i := range uint16(flows) {
				if got := runTC(t, tc, udp4(local, remote, 40000+i, 53)); got != tcOK {
					t.Fatalf("query %d: verdict %d", i, got)
				}
			}
			for n := range 3 * size {
				src := mfAddr(n)
				if kind == "requests" {
					if got := runPacket(t, xdp, mfUDP(src, 40000, 5353)); got != xdpPas {
						t.Fatalf("request %d: verdict %d", n, got)
					}
					continue
				}
				if got := runPacket(t, xdp, cutUDP6(uint32(n))); got != xdpPas {
					t.Fatalf("cut frame %d: verdict %d", n, got)
				}
			}
			if n := countEntries(t, xdp.Maps[mapConntrackIn]); n < size/2 {
				t.Fatalf("%d entries of clients: they are kept elsewhere", n)
			}
			for i := range uint16(flows) {
				if got := runPacket(t, xdp, udp4(remote, local, 53, 40000+i)); got != xdpPas {
					t.Fatalf("answer %d of %d: verdict %d", i, flows, got)
				}
			}
		})
	}
}

// Under SYN pressure a UDP client still gets its answer from a host with an
// egress default deny, and no answer takes an entry in the table of the host's
// own flows.
func TestKernelInboundUDPUnderSynPressure(t *testing.T) {
	for name, egress := range map[string]uint32{"egress allow": 0, "egress deny": 1} {
		t.Run(name, func(t *testing.T) {
			xdp, tc := packetPair(t)
			udpPolicy(t, xdp)
			putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: egress})
			putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: 443, Proto: protoTCP, Direction: PortDirIngress}, PortPolicyVal{})
			setSynPressure(t, xdp)
			for i := range uint16(20) {
				if got := runPacket(t, xdp, udp4(remote, local, 40000+i, 5353)); got != xdpPas {
					t.Fatalf("request %d: verdict %d", i, got)
				}
				if got := runTC(t, tc, udp4(local, remote, 5353, 40000+i)); got != tcOK {
					t.Fatalf("answer %d: verdict %d", i, got)
				}
			}
			// A SYN that allocates nothing shows that the pressure still holds.
			if got := runPacket(t, xdp, tcp4(remote, local, 40000, 443, 0x02)); got != xdpPas {
				t.Fatalf("SYN: verdict %d", got)
			}
			if n := countEntries(t, xdp.Maps[mapConntrack]); n != 0 {
				t.Errorf("%d entries in %s, want none", n, mapConntrack)
			}
		})
	}
}

// Objects of two agents side by side: loaded by an agent that does not know the
// second table, both programs keep every flow in the first one.
func TestKernelInboundTableOnlyWhenShared(t *testing.T) {
	for _, one := range []bool{false, true} {
		t.Run(fmt.Sprintf("one table %v", one), func(t *testing.T) {
			oneFlowTable = one
			t.Cleanup(func() { oneFlowTable = false })
			xdp, tc := packetPair(t)
			udpPolicy(t, xdp)
			answer := udp4(local, remote, 5353, 40000)
			if got := runTC(t, tc, answer); got != tcShot {
				t.Fatalf("answer without a request: verdict %d", got)
			}
			if got := runPacket(t, xdp, udp4(remote, local, 40000, 5353)); got != xdpPas {
				t.Fatalf("request: verdict %d", got)
			}
			if got := runTC(t, tc, answer); got != tcOK {
				t.Fatalf("answer: verdict %d", got)
			}
			want := map[string]bool{mapConntrack: one, mapConntrackIn: !one}
			for name, has := range want {
				if got := xdp.Maps[name].Lookup(udpConnKey(remote, local, 40000, 5353), &ConnVal{}) == nil; got != has {
					t.Errorf("%s holds the request: %v, want %v", name, got, has)
				}
			}
		})
	}
}

// The list of connections shows both tables, and neither one hides the other.
func TestKernelListConnectionsBothTables(t *testing.T) {
	xdp, _ := packetPair(t)
	m, _ := bareManager(t, MapSizes{}, xdp, nil)
	now := monoNow(t)
	fill := func(table string, proto uint8, n int) {
		for i := range uint16(n) {
			k := connKey4(remote, local, 1000+i, 53)
			k.Proto = proto
			putPacketMap(t, xdp, table, k, ConnVal{FirstSeenNs: now, LastSeenNs: now})
		}
	}
	for _, tc := range []struct{ tcp, udp, wantTCP, wantUDP int }{
		{3, 0, 3, 0}, {3, 4, 3, 4}, {30, 4, 16, 4}, {30, 40, 10, 10}, {30, 60, 10, 10},
	} {
		fill(mapConntrack, protoTCP, tc.tcp)
		fill(mapConntrackIn, protoUDP, tc.udp)
		conns, err := m.ListConnections(20)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]int{}
		for _, c := range conns {
			got[c.Proto]++
		}
		if got["TCP"] != tc.wantTCP || got["UDP"] != tc.wantUDP {
			t.Errorf("%d TCP and %d UDP flows, 20 asked for: %v", tc.tcp, tc.udp, got)
		}
	}
}

// cutUDP6 is a frame of client n, cut before its ports.
func cutUDP6(n uint32) []byte {
	const optLen = 1400
	p := farPorts(udp6n(remote6, local6, 40000, 5353, 0), optLen)[:54+optLen+4]
	binary.BigEndian.PutUint32(p[34:38], n)
	return p
}
