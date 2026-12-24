//go:build linux

package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// What a TCP segment may change in the firewall's state before the kernel
// has checked its sequence number, and which segments the scan checks read.

// runTCIngress runs a packet through the TC ingress program.
func runTCIngress(t *testing.T, tc *cebpf.Collection, p []byte) uint32 {
	t.Helper()
	ret, _, err := tc.Programs["wafio_tc_ingress"].Test(p)
	if err != nil {
		t.Fatal(err)
	}
	return ret
}

// flowEntry reads the conntrack entry of a TCP flow, nil when there is none.
func flowEntry(t *testing.T, c *cebpf.Collection, key ConnKey) *ConnVal {
	t.Helper()
	var cv ConnVal
	err := c.Maps[mapConntrack].Lookup(key, &cv)
	if errors.Is(err, cebpf.ErrKeyNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return &cv
}

// Only segments that no open connection sends count towards a port scan and
// are dropped for one: the peer keeps its connections and its answers.
func TestKernelPortScanSparesConnections(t *testing.T) {
	const limit = 3
	setup := func(t *testing.T) *cebpf.Collection {
		c := packetTestCollection(t)
		putPacketMap(t, c, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
		putPacketMap(t, c, mapPortscanCfg, uint32(0), PortScanConfig{WindowNs: 60_000_000_000, MaxUniquePorts: limit, Action: 1})
		return c
	}
	for _, flags := range []byte{0x02, 0xc2, 0x00, 0x01, 0x29, 0x08} {
		t.Run(fmt.Sprintf("scan flags %#02x", flags), func(t *testing.T) {
			c := setup(t)
			for port := uint16(1); port <= limit; port++ {
				if got := runPacket(t, c, tcp4(remote, local, 40000, port, flags)); got != xdpPas {
					t.Fatalf("port %d of %d: verdict %d", port, limit, got)
				}
			}
			for try := 1; try <= 2; try++ {
				if got := runPacket(t, c, tcp4(remote, local, 40000, limit+1, flags)); got != xdpDrp {
					t.Fatalf("port over the limit, try %d: verdict %d, want drop", try, got)
				}
			}
			// The ports it reached within the limit stay open to the address.
			for port := uint16(1); port <= limit; port++ {
				if got := runPacket(t, c, tcp4(remote, local, 40001, port, 0x02)); got != xdpPas {
					t.Errorf("new connection to port %d: verdict %d", port, got)
				}
			}
			for _, open := range []byte{0x12, 0x10, 0x18, 0x11, 0x14, 0x04} {
				if got := runPacket(t, c, tcp4(remote, local, 443, 50000, open)); got != xdpPas {
					t.Errorf("segment %#02x of a connection with the same peer: verdict %d", open, got)
				}
			}
		})
	}
	t.Run("many connections to one server", func(t *testing.T) {
		c := setup(t)
		for port := uint16(50000); port < 50040; port++ {
			for _, flags := range []byte{0x12, 0x10, 0x11} {
				if got := runPacket(t, c, tcp4(remote, local, 443, port, flags)); got != xdpPas {
					t.Fatalf("answer %#02x to port %d: verdict %d", flags, port, got)
				}
			}
		}
		if got := runPacket(t, c, tcp4(remote, local, 40000, 22, 0x02)); got != xdpPas {
			t.Fatalf("connection of that server to this host: verdict %d", got)
		}
	})
}

// Each scan setting reads the flags that make the scan, whatever PSH, URG and
// the ECN bits say, and no segment of a connection matches. A XMAS probe
// without SYN, RST and ACK is a FIN probe too.
func TestKernelScanFlags(t *testing.T) {
	const xmas, null, fin = 1, 2, 4
	flags := map[byte]int{
		0x29: xmas | fin, 0xe9: xmas | fin, 0x2b: xmas, 0x3f: xmas,
		0x00: null, 0x40: null, 0x80: null, 0xc0: null, 0x08: null, 0x20: null,
		0x01: fin, 0x41: fin, 0xc1: fin, 0x09: fin, 0x21: fin,
		0x02: 0, 0xc2: 0, 0x12: 0, 0x52: 0, 0x10: 0, 0x18: 0, 0x11: 0, 0x19: 0, 0xd1: 0, 0x04: 0, 0x14: 0, 0x30: 0, 0x38: 0,
	}
	for setting, cfg := range map[int]AnomalyConfig{
		xmas: {DetectXmas: 1, Action: 1},
		null: {DetectNull: 1, Action: 1},
		fin:  {DetectFinOnly: 1, Action: 1},
	} {
		_, tc := packetPair(t)
		putPacketMap(t, tc, mapConfig, uint32(0), GlobalConfig{Enabled: 1})
		putPacketMap(t, tc, mapAnomalyConfig, uint32(0), cfg)
		for f, kinds := range flags {
			want := uint32(tcOK)
			if kinds&setting != 0 {
				want = tcShot
			}
			if got := runTCIngress(t, tc, tcp4(remote, local, 40000, 443, f)); got != want {
				t.Errorf("%+v, flags %#02x: verdict %d, want %d", cfg, f, got, want)
			}
		}
	}
}

// The host's own FIN or RST closes a connection it accepted, and its SYN-ACK
// starts a new one on the same ports. No segment of the peer does either: until
// the SYN-ACK the host's answer to a SYN, the ACK of a TIME_WAIT socket, passes
// egress Deny All.
func TestKernelHostClosesAcceptedConnection(t *testing.T) {
	const port = 8443
	in := func(flags byte) []byte { return tcp4(remote, local, 40000, port, flags) }
	out := func(flags byte) []byte { return tcp4(local, remote, port, 40000, flags) }
	key := connKey4(remote, local, 40000, port)
	for _, tc := range []struct {
		name      string
		peer      byte
		host      byte
		hostState uint32
	}{
		{"peer RST, host FIN", 0x04, 0x11, 2},
		{"peer RST|ACK, host RST", 0x14, 0x14, 3},
		{"peer FIN, host FIN", 0x11, 0x11, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			xdp, tcc := packetPair(t)
			putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1, EnableRatelimit: 1})
			state := func(step string, want uint32) *ConnVal {
				t.Helper()
				cv := flowEntry(t, xdp, key)
				if cv == nil || cv.TCPState != want {
					t.Fatalf("%s: entry %+v, want state %d", step, cv, want)
				}
				return cv
			}
			runPacket(t, xdp, in(0x02))
			runTC(t, tcc, out(0x12))
			runPacket(t, xdp, in(0x10))
			runTC(t, tcc, withData(out(0x18), 1))
			state("accepted", 1)

			runPacket(t, xdp, in(tc.peer))
			state("peer close", 1)
			// The connection still counts as accepted: no rate limit.
			putPacketMap(t, xdp, mapRateConfig, uint32(0), RateConfig{WindowNs: 10_000_000_000, MaxPPS: 1, BurstPPS: 1, Action: 1})
			for i := 0; i < 20; i++ {
				if got := runPacket(t, xdp, in(0x18)); got != xdpPas {
					t.Fatalf("data %d after the peer's close: verdict %d", i, got)
				}
			}
			putPacketMap(t, xdp, mapRateConfig, uint32(0), RateConfig{})

			runTC(t, tcc, out(tc.host))
			closed := state("host close", tc.hostState)
			putPacketMap(t, xdp, mapPortPolicy, PortPolicyKey{Port: port, Proto: 6}, PortPolicyVal{})
			putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultIngress: 1, DefaultEgress: 1})
			runPacket(t, xdp, in(0x02))
			state("SYN", tc.hostState)
			if got := runTC(t, tcc, out(0x10)); got != tcOK {
				t.Fatalf("ACK of the TIME_WAIT socket: verdict %d", got)
			}
			runPacket(t, xdp, in(0x02))
			if got := runTC(t, tcc, out(0x12)); got != tcOK {
				t.Fatalf("SYN-ACK: verdict %d", got)
			}
			cv := state("new connection", 0)
			if cv.FlagsSeen&(ConnVerified|ConnHostAcked) != ConnVerified || cv.FirstSeenNs <= closed.FirstSeenNs {
				t.Fatalf("the new connection has the history of the old one: %+v", cv)
			}
			runPacket(t, xdp, in(0x10))
			state("new connection accepted", 1)
		})
	}
	t.Run("connection the host has not accepted", func(t *testing.T) {
		xdp, _ := packetPair(t)
		putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
		runPacket(t, xdp, in(0x02))
		runPacket(t, xdp, in(0x04))
		if cv := flowEntry(t, xdp, key); cv == nil || cv.TCPState != 3 {
			t.Fatalf("entry %+v, want state 3", cv)
		}
	})
}

// The entry of a flow this host opened is the host's: neither a close nor an
// idle time ends it for the peer's packets, so the flow stays under the egress
// policy when a listener shares its local port.
func TestKernelHostFlowStaysHostFlow(t *testing.T) {
	for _, fam := range adoptFamilies {
		for _, tc := range []struct {
			name string
			idle uint64 // seconds
			peer byte
		}{
			{"peer FIN", 0, 0x11},
			{"peer RST", 0, 0x14},
			{"idle", 400, 0x10},
		} {
			t.Run(fam.name+"/"+tc.name, func(t *testing.T) {
				// The accepting side has a listener and a connection on one
				// port, like a process that listens on the port it connects from.
				lc, _ := acceptedLoopback(t, fam.network, 0, 0)
				xdp, tcc := packetPair(t)
				putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
				putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultEgress: 1})
				putPacketMap(t, xdp, mapConntrack, connKey4(lc.host, lc.host, lc.srvPort, lc.cliPort),
					ConnVal{FirstSeenNs: 1, LastSeenNs: monoNow(t) - tc.idle*1_000_000_000, TCPState: 1, FlagsSeen: ConnOutbound})
				runPacket(t, xdp, fam.pkt(lc.host, lc.host, lc.cliPort, lc.srvPort, tc.peer))
				if cv := flowEntry(t, xdp, connKey4(lc.host, lc.host, lc.srvPort, lc.cliPort)); cv == nil || cv.TCPState != 1 || cv.FlagsSeen&ConnOutbound == 0 {
					t.Fatalf("entry of the host's flow after the peer's segment: %+v", cv)
				}
				if got := runTC(t, tcc, fam.pkt(lc.host, lc.host, lc.srvPort, lc.cliPort, 0x18)); got != tcShot {
					t.Fatalf("data on the host's flow under egress Deny All: verdict %d, want drop", got)
				}
			})
		}
	}
}

// The host answers a segment of a connection it lost with a reset, which passes
// egress Deny All and leaves no entry. A reset of a flow the host opened, or one
// that carries data, meets the policy, and so does any other segment.
func TestKernelResetOfUnknownConnection(t *testing.T) {
	const idle = 400_000_000_000
	for _, fam := range adoptFamilies {
		for _, tc := range []struct {
			name    string
			entry   uint32 // marks of a stale inbound or a host-opened entry, 0 none
			flags   byte
			options int // bytes past the 20 of the TCP header
			payload int
			want    uint32
		}{
			{"rst", 0, 0x04, 0, 0, tcOK},
			{"rst-ack", 0, 0x14, 0, 0, tcOK},
			{"rst with timestamps", 0, 0x14, 12, 0, tcOK},
			{"signed rst", 0, 0x14, 20, 0, tcOK},
			{"rst with longer options", 0, 0x14, 24, 0, tcShot},
			{"rst with full options", 0, 0x04, 40, 0, tcShot},
			{"rst on a stale entry", ConnVerified, 0x04, 0, 0, tcOK},
			{"rst with data", 0, 0x14, 0, 8, tcShot},
			{"rst of a host flow", ConnOutbound, 0x14, 0, 0, tcShot},
			{"rst of a host flow seen from the peer", ConnReply, 0x14, 0, 0, tcShot},
			{"ack", 0, 0x10, 0, 0, tcShot},
			{"ack on a stale entry", ConnVerified, 0x10, 0, 0, tcShot},
			{"fin-ack", 0, 0x11, 0, 0, tcShot},
			{"syn-ack", 0, 0x12, 0, 0, tcShot},
			{"syn", 0, 0x02, 0, 0, tcShot},
		} {
			t.Run(fam.name+"/"+tc.name, func(t *testing.T) {
				port := freeTCPPort(t)
				xdp, c := packetPair(t)
				putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
				putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultEgress: 1})
				entries := uint64(0)
				if tc.entry != 0 {
					key := connKey4(fam.remote, fam.local, 50000, port)
					if tc.entry == ConnOutbound {
						key = connKey4(fam.local, fam.remote, port, 50000)
					}
					putPacketMap(t, xdp, mapConntrack, key, ConnVal{FirstSeenNs: 1, LastSeenNs: monoNow(t) - idle, FlagsSeen: tc.entry})
					entries = 1
				}
				p := withTCPPayload(fam.pkt(fam.local, fam.remote, port, 50000, tc.flags), tc.options+tc.payload, true)
				doff := 46 // byte 12 of the TCP header behind Ethernet and IPv4
				if fam.name == "ipv6" {
					doff = 66
				}
				p[doff] = byte(5+tc.options/4) << 4
				if got := runTC(t, c, p); got != tc.want {
					t.Errorf("verdict %d, want %d", got, tc.want)
				}
				if n := countEntries(t, xdp.Maps[mapConntrack]); n != entries {
					t.Errorf("%d entries, want %d", n, entries)
				}
			})
		}
	}
}

// The host closed its direction of an accepted connection, which then went quiet
// past the lifetime of its entry. The kernel still holds the connection, so an
// ACK of the host, a keepalive, passes egress Deny All; for an entry without a
// connection it does not.
func TestKernelQuietAcceptedConnection(t *testing.T) {
	for _, fam := range adoptFamilies {
		for _, tc := range []struct {
			name string
			held bool
			want uint32
		}{{"held by the kernel", true, tcOK}, {"unknown to the kernel", false, tcShot}} {
			t.Run(fam.name+"/"+tc.name, func(t *testing.T) {
				lc := establishedLoopback(t, fam.network)
				cport := lc.cliPort
				if !tc.held {
					cport = freeTCPPort(t)
				}
				xdp, c := packetPair(t)
				putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
				putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultEgress: 1})
				putPacketMap(t, xdp, mapConntrack, connKey4(lc.host, lc.host, cport, lc.srvPort), ConnVal{
					FirstSeenNs: 1, LastSeenNs: monoNow(t) - 400_000_000_000, TCPState: 2, FlagsSeen: 0x1b | ConnVerified | ConnHostAcked,
				})
				if got := runTC(t, c, fam.pkt(lc.host, lc.host, lc.srvPort, cport, 0x10)); got != tc.want {
					t.Errorf("verdict %d, want %d", got, tc.want)
				}
				if n := countEntries(t, xdp.Maps[mapConntrack]); n != 1 {
					t.Errorf("%d entries, want the inbound one only", n)
				}
			})
		}
	}
}

// A SYN proves nothing about the host's side of a flow: it renews no closed
// connection, and it opens no way out for a flow of the host.
func TestKernelSynOpensNoWayOut(t *testing.T) {
	const port = 8443
	in := func(flags byte) []byte { return tcp4(remote, local, 40000, port, flags) }
	out := func(flags byte) []byte { return tcp4(local, remote, port, 40000, flags) }
	key := connKey4(remote, local, 40000, port)
	const accepted = 0x1b | ConnVerified | ConnHostAcked
	for _, tc := range []struct {
		name  string
		entry *ConnVal // before the SYN
		idle  uint64   // seconds between the peer's segments and the host's
		host  byte
		want  uint32
	}{
		{"no entry, ACK", nil, 0, 0x10, tcShot},
		{"no entry, data", nil, 0, 0x18, tcShot},
		{"no entry, SYN", nil, 0, 0x02, tcShot},
		{"host flow, data", &ConnVal{TCPState: 1, FlagsSeen: 0x10 | ConnReply}, 0, 0x18, tcShot},
		{"host flow, SYN-ACK", &ConnVal{TCPState: 1, FlagsSeen: 0x10 | ConnReply}, 0, 0x12, tcOK},
		{"closed connection, SYN", &ConnVal{TCPState: 2, FlagsSeen: accepted}, 0, 0x02, tcShot},
		{"closed connection, last segments", &ConnVal{TCPState: 2, FlagsSeen: accepted}, 0, 0x11, tcOK},
		{"closed connection, idle", &ConnVal{TCPState: 2, FlagsSeen: accepted}, 400, 0x18, tcShot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requirePortFree(t, port)
			xdp, c := packetPair(t)
			putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
			putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultEgress: 1})
			if tc.entry != nil {
				e := *tc.entry
				e.FirstSeenNs, e.LastSeenNs = 1, monoNow(t)
				putPacketMap(t, xdp, mapConntrack, key, e)
			}
			runPacket(t, xdp, in(0x02))
			runPacket(t, xdp, in(0x10))
			cv := flowEntry(t, xdp, key)
			if cv == nil {
				t.Fatal("no entry after the SYN")
			}
			cv.LastSeenNs -= tc.idle * 1_000_000_000
			putPacketMap(t, xdp, mapConntrack, key, *cv)
			if got := runTC(t, c, out(tc.host)); got != tc.want {
				t.Errorf("verdict %d, want %d (entry %+v)", got, tc.want, cv)
			}
		})
	}
}

// The peer's reset answers a flow this host opened: to its SYN, and to its data
// when the peer lost the connection. It passes ingress Deny All and neither ends
// nor opens the flow.
func TestKernelResetAnswersHostFlow(t *testing.T) {
	for _, fam := range adoptFamilies {
		for _, tc := range []struct {
			name       string
			host, peer byte
			want       uint32
			state      uint32
		}{
			{"port closed", 0x02, 0x14, xdpPas, 0},
			{"connection lost by the peer", 0x18, 0x04, xdpPas, 1},
			{"connection reset by the peer", 0x18, 0x14, xdpPas, 1},
			{"old connection still open at the peer", 0x02, 0x10, xdpPas, 0},
			{"syn to a syn", 0x02, 0x02, xdpDrp, 0},
			{"rst-syn", 0x18, 0x06, xdpDrp, 1},
			{"no flow", 0, 0x14, xdpDrp, 0},
		} {
			t.Run(fam.name+"/"+tc.name, func(t *testing.T) {
				requirePortFree(t, 40000)
				xdp, c := packetPair(t)
				putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
				putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultIngress: 1})
				key := connKey4(fam.local, fam.remote, 40000, 443)
				if tc.host != 0 {
					runTC(t, c, fam.pkt(fam.local, fam.remote, 40000, 443, tc.host))
				}
				if got := runPacket(t, xdp, fam.pkt(fam.remote, fam.local, 443, 40000, tc.peer)); got != tc.want {
					t.Errorf("verdict %d, want %d", got, tc.want)
				}
				if cv := flowEntry(t, xdp, key); (cv != nil) != (tc.host != 0) || cv != nil && cv.TCPState != tc.state {
					t.Errorf("entry %+v, want state %d", cv, tc.state)
				}
			})
		}
	}
}

// A FIN of the host ends its own direction only: the rest of the answer passes
// ingress Deny All, for a container too, whose socket the host does not hold.
// The host's reset ends the flow. Either frees the entry of the replies.
func TestKernelHostFinKeepsTheAnswer(t *testing.T) {
	for _, fam := range adoptFamilies {
		t.Run(fam.name, func(t *testing.T) {
			requirePortFree(t, 40000)
			xdp, c := packetPair(t)
			putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
			putPacketMap(t, xdp, mapPortPolicyConfig, uint32(0), PortPolicyConfig{Enabled: 1, DefaultIngress: 1})
			key := connKey4(fam.local, fam.remote, 40000, 443)
			step := func(name string, host byte, peer []byte, state int) {
				t.Helper()
				runTC(t, c, fam.pkt(fam.local, fam.remote, 40000, 443, host))
				cv := flowEntry(t, xdp, key)
				if state < 0 && cv != nil || state >= 0 && (cv == nil || cv.TCPState != uint32(state)) {
					t.Fatalf("%s: entry %+v, want state %d", name, cv, state)
				}
				for _, f := range peer {
					if got := runPacket(t, xdp, fam.pkt(fam.remote, fam.local, 443, 40000, f)); (got == xdpPas) != (state >= 0) {
						t.Fatalf("%s: answer %#02x: verdict %d", name, f, got)
					}
				}
				replies := flowEntry(t, xdp, connKey4(fam.remote, fam.local, 443, 40000))
				if open := state == 0 || state == 1; (replies != nil) != open {
					t.Fatalf("%s: entry of the replies %+v, want one: %v", name, replies, open)
				}
			}
			step("SYN", 0x02, []byte{0x12}, 0)
			step("request", 0x18, []byte{0x10}, 1)
			step("FIN", 0x11, []byte{0x10, 0x18, 0x18, 0x11}, 2)
			step("last ACK", 0x10, []byte{0x11}, 2)
			step("new connection on the same ports", 0x02, []byte{0x12}, 0)
			step("reset", 0x14, []byte{0x18}, -1)
			// The first segment after a restart of the agent can be the FIN.
			step("FIN of a flow no map knows", 0x11, []byte{0x18, 0x11}, 2)
		})
	}
}

// An inbound frame that carries the host's address as its source does not
// renew the entry of the flow it names.
func TestKernelInboundFrameLeavesHostFlow(t *testing.T) {
	xdp, _ := packetPair(t)
	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
	for _, proto := range []uint8{6, 17} {
		key := connKey4(local, remote, 50000, 443)
		p := tcp4(local, remote, 50000, 443, 0x10)
		if proto == 17 {
			key, p = udpConnKey(local, remote, 50000, 443), udp4(local, remote, 50000, 443)
		}
		want := ConnVal{FirstSeenNs: 1, LastSeenNs: monoNow(t) - 20_000_000_000, Packets: 1, TCPState: 1, FlagsSeen: ConnOutbound}
		putPacketMap(t, xdp, mapConntrack, key, want)
		runPacket(t, xdp, p)
		if cv := flowEntry(t, xdp, key); cv == nil || *cv != want {
			t.Errorf("protocol %d: entry %+v, want %+v", proto, cv, want)
		}
	}
}

// A segment that opens no connection gets an entry only when the kernel holds
// its connection, under SYN pressure as well.
func TestKernelEntryNeedsConnection(t *testing.T) {
	for _, fam := range adoptFamilies {
		for _, pressure := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/pressure=%v", fam.name, pressure), func(t *testing.T) {
				lc, _ := acceptedLoopback(t, fam.network, 0, 0)
				xdp, _ := packetPair(t)
				putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableConntrack: 1})
				if pressure {
					setSynPressure(t, xdp)
				}
				free := freeTCPPort(t)
				for _, flags := range []byte{0x10, 0x18, 0x11, 0x12, 0x14, 0x04, 0x00} {
					runPacket(t, xdp, fam.pkt(fam.remote, fam.local, 40000, free, flags))
					runPacket(t, xdp, fam.pkt(fam.remote, fam.local, 40000, lc.srvPort, flags))
				}
				if n := countEntries(t, xdp.Maps[mapConntrack]); n != 0 {
					t.Fatalf("%d entries for segments of no connection", n)
				}
				runPacket(t, xdp, fam.pkt(lc.host, lc.host, lc.cliPort, lc.srvPort, 0x10))
				if flowEntry(t, xdp, connKey4(lc.host, lc.host, lc.cliPort, lc.srvPort)) == nil {
					t.Fatal("no entry for a segment of an accepted connection")
				}
			})
		}
	}
}

// SYN pressure spares only a connection the host has accepted and answered.
func TestKernelSynPressureNeedsAcceptedFlow(t *testing.T) {
	pinToOneCPU(t) // the pressure window is per CPU
	xdp, _ := packetPair(t)
	putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableSynflood: 1, EnableConntrack: 1})
	setSynPressure(t, xdp)
	for _, tc := range []struct {
		name  string
		flags uint32
		want  uint32
	}{
		{"answered", 0x10 | ConnVerified | ConnHostAcked, xdpPas},
		{"accepted only", 0x12 | ConnVerified, xdpDrp},
		{"seen from the peer only", 0x10, xdpDrp},
	} {
		putPacketMap(t, xdp, mapConntrack, connKey4(remote, local, 40000, 443),
			ConnVal{FirstSeenNs: 1, LastSeenNs: monoNow(t), TCPState: 1, FlagsSeen: tc.flags})
		if got := runPacket(t, xdp, tcp4(remote, local, 40000, 443, 0x02)); got != tc.want {
			t.Errorf("SYN on a connection %s: verdict %d, want %d", tc.name, got, tc.want)
		}
	}
}

// withData gives a frame of tcp4 or tcp6 size bytes of data.
func withData(p []byte, size int) []byte {
	if p[14]>>4 == 4 {
		binary.BigEndian.PutUint16(p[16:18], uint16(len(p)-14+size))
	}
	return append(p, make([]byte, size)...)
}

// tcp4Options is tcp4 with four bytes of options in the IP header.
func tcp4Options(src, dst string, sport, dport uint16, flags byte) []byte {
	p := slices.Insert(tcp4(src, dst, sport, dport, flags), 34, 1, 1, 1, 0) // NOP, NOP, NOP, end
	p[14] = 0x46
	return withData(p, 0)
}

// A connection is accepted from the first segment that the host sends only after
// the handshake. A half-open one sends a bare ACK of the client's SYN as well.
// The frames are padded to 60 bytes, as the network card of a guest does it.
func TestKernelAcceptedAfterHandshake(t *testing.T) {
	type segment struct {
		flags byte
		ack   uint32
		data  int
		long  bool // too long for the length field of IPv4
	}
	bare := segment{flags: 0x10, ack: 101}
	options := adoptFamily{name: "ipv4 with options", local: local, remote: remote, pkt: tcp4Options}
	for _, fam := range append(slices.Clone(adoptFamilies), options) {
		for _, tc := range []struct {
			name string
			host []segment
			want uint32 // for a SYN on the same ports under SYN pressure
		}{
			{"bare ACK of the SYN", []segment{bare, bare}, xdpDrp},
			{"ACK of data", []segment{{flags: 0x10, ack: 102}}, xdpPas},
			{"data", []segment{{flags: 0x18, ack: 101, data: 1}}, xdpPas},
			{"long packet of data", []segment{{flags: 0x18, ack: 101, data: 1, long: true}}, xdpPas},
			{"FIN", []segment{{flags: 0x11, ack: 101}}, xdpPas},
			{"bare ACK after a second SYN-ACK", []segment{{flags: 0x12, ack: 202}, {flags: 0x10, ack: 202}}, xdpDrp},
			{"data after a bare ACK", []segment{bare, {flags: 0x18, ack: 101, data: 1}}, xdpPas},
		} {
			t.Run(fam.name+", "+tc.name, func(t *testing.T) {
				xdp, tcc := packetPair(t)
				putPacketMap(t, xdp, mapConfig, uint32(0), GlobalConfig{Enabled: 1, EnableSynflood: 1, EnableConntrack: 1})
				in := func(flags byte) uint32 { return runPacket(t, xdp, fam.pkt(fam.remote, fam.local, 40000, 443, flags)) }
				out := func(s segment) {
					t.Helper()
					p := fam.pkt(fam.local, fam.remote, 443, 40000, s.flags)
					binary.BigEndian.PutUint32(p[len(p)-12:], s.ack)
					p = withData(p, s.data)
					if s.long && p[14]>>4 == 4 {
						binary.BigEndian.PutUint16(p[16:18], 0)
					}
					p = append(p, make([]byte, max(0, 60-len(p)))...)
					if got := runTC(t, tcc, p); got != tcOK {
						t.Fatalf("host segment %+v: verdict %d", s, got)
					}
				}
				in(0x02)
				out(segment{flags: 0x12, ack: 101})
				in(0x10)
				for _, s := range tc.host {
					out(s)
				}
				setSynPressure(t, xdp)
				if got := in(0x02); got != tc.want {
					t.Errorf("SYN under pressure: verdict %d, want %d", got, tc.want)
				}
			})
		}
	}
}

// setSynPressure puts the host over its SYN pressure threshold for a second.
func setSynPressure(t *testing.T, c *cebpf.Collection) {
	t.Helper()
	putPacketMap(t, c, mapRateConfig, uint32(0), RateConfig{WindowNs: 1_000_000_000, MaxSynPPS: 1000, SynPressurePPS: 1, Action: 1})
	cpus, err := cebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	type pressure struct{ WindowStartNs, Count uint64 }
	vals := make([]pressure, cpus)
	for i := range vals {
		vals[i] = pressure{WindowStartNs: monoNow(t), Count: 1000}
	}
	if err := c.Maps["wafio_syn_pressure"].Update(uint32(0), vals, cebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}
