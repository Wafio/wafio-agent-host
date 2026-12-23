//go:build linux

package ebpf

import (
	"fmt"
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
