package main

import "testing"

func TestBuildKinds(t *testing.T) {
	src, dst := source(7, 256), [4]byte{198, 18, 50, 1}
	tests := []struct {
		kind  string
		proto byte
		size  int
		flags byte
	}{
		{kindSYN, 6, ipHeader + tcpHeader, 0x02},
		{kindACK, 6, ipHeader + tcpHeader, 0x10},
		{kindUDP, 17, ipHeader + udpHeader + udpPayload, 0},
	}
	for _, tc := range tests {
		pkt := build(make([]byte, 0, 64), tc.kind, src, dst, 5)
		if len(pkt) != tc.size || pkt[0] != 0x45 || pkt[9] != tc.proto {
			t.Errorf("%s: size %d proto %d header %#x", tc.kind, len(pkt), pkt[9], pkt[0])
		}
		if [4]byte(pkt[12:16]) != src || [4]byte(pkt[16:20]) != dst {
			t.Errorf("%s: addresses %v %v", tc.kind, pkt[12:16], pkt[16:20])
		}
		if tc.proto == 6 && pkt[ipHeader+13] != tc.flags {
			t.Errorf("%s: flags %#x", tc.kind, pkt[ipHeader+13])
		}
	}
}

func TestSourcesDiffer(t *testing.T) {
	seen := map[[4]byte]bool{}
	for i := range 256 {
		seen[source(i, 256)] = true
	}
	if len(seen) != 256 {
		t.Fatalf("%d distinct sources of 256", len(seen))
	}
	if a := source(0, 256); a[0] != 198 || a[1] != 19 {
		t.Fatalf("source %v is outside 198.19.0.0/16", a)
	}
}

func TestMixCyclesKinds(t *testing.T) {
	got := []string{kindAt(kindMix, 0), kindAt(kindMix, 1), kindAt(kindMix, 2), kindAt(kindMix, 3)}
	want := []string{kindSYN, kindUDP, kindACK, kindSYN}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("mix = %v, want %v", got, want)
		}
	}
}
