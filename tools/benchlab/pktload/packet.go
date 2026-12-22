package main

import "encoding/binary"

const (
	ipHeader   = 20
	tcpHeader  = 20
	udpHeader  = 8
	udpPayload = 16
	// sourceBase starts the spoofed source range, 198.19.0.0/16.
	sourceBase = 198<<24 | 19<<16
)

// The kinds of packet the sender makes. A mix cycles through all three.
const (
	kindSYN = "syn"
	kindACK = "ack"
	kindUDP = "udp"
	kindMix = "mix"
)

const (
	tcpPort = 8080
	udpPort = 53123
)

// source is the spoofed source address number i of count, as 4 bytes.
func source(i, count int) [4]byte {
	n := uint32(sourceBase) + uint32(i%count)%65000 + 1
	var a [4]byte
	binary.BigEndian.PutUint32(a[:], n)
	return a
}

// build writes one IPv4 packet of the kind into buf and returns it. The kernel
// fills the IP checksum of a raw socket packet; the transport checksum stays
// zero, which a UDP receiver accepts and a TCP stack would drop after the
// firewall has seen the packet, where the lab measures.
func build(buf []byte, kind string, src, dst [4]byte, n int) []byte {
	sport := uint16(1024 + n%60000)
	buf = buf[:0]
	var l4 int
	var proto byte
	switch kind {
	case kindUDP:
		l4, proto = udpHeader+udpPayload, 17
	default:
		l4, proto = tcpHeader, 6
	}
	buf = append(buf, make([]byte, ipHeader+l4)...)
	buf[0] = 0x45
	buf[8], buf[9] = 64, proto
	copy(buf[12:], src[:])
	copy(buf[16:], dst[:])
	t := buf[ipHeader:]
	binary.BigEndian.PutUint16(t[0:], sport)
	switch kind {
	case kindUDP:
		binary.BigEndian.PutUint16(t[2:], udpPort)
		binary.BigEndian.PutUint16(t[4:], uint16(l4))
	case kindSYN, kindACK:
		binary.BigEndian.PutUint16(t[2:], tcpPort)
		binary.BigEndian.PutUint32(t[4:], uint32(n))
		t[12] = 5 << 4
		t[13] = 0x02
		if kind == kindACK {
			t[13] = 0x10
			binary.BigEndian.PutUint32(t[8:], uint32(n))
		}
		binary.BigEndian.PutUint16(t[14:], 1024)
	}
	return buf
}

// kindAt is the kind of packet number n of a run.
func kindAt(kind string, n int) string {
	if kind != kindMix {
		return kind
	}
	return [...]string{kindSYN, kindUDP, kindACK}[n%3]
}
