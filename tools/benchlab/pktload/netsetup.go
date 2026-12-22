package main

import (
	"bufio"
	"fmt"
	"net"
	"os"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	hostAddr   = "198.18.50.1"
	peerAddr   = "198.18.50.2"
	probeFirst = 10 // probe sources are 198.18.50.10 and up
)

// probeAddr is the address of probe source i in the peer namespace.
func probeAddr(i int) [4]byte { return [4]byte{198, 18, 50, byte(probeFirst + i)} }

// runHold keeps the network namespace it was started in alive. The lab starts
// it with CLONE_NEWNET and the other commands join it by pid.
func runHold() error {
	fmt.Println("ready")
	_, err := bufio.NewReader(os.Stdin).ReadByte()
	return err
}

// runSetup makes the veth pair: the host end stays here and gets the address
// the agent's firewall faces, the peer end moves into the namespace of pid.
func runSetup(pid int, hostIf, peerIf string, probes int) error {
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostIf}, PeerName: peerIf}
	if err := netlink.LinkAdd(veth); err != nil {
		return fmt.Errorf("create the veth pair: %w", err)
	}
	peer, err := netlink.LinkByName(peerIf)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetNsPid(peer, pid); err != nil {
		return fmt.Errorf("move the peer end: %w", err)
	}
	host, err := netlink.LinkByName(hostIf)
	if err != nil {
		return err
	}
	if err := addAddr(netlink.AddrAdd, host, hostAddr); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(host); err != nil {
		return err
	}
	// Strict reverse path filtering, as a server runs it: a spoofed source has
	// no route back and is dropped after the firewall instead of being answered.
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+hostIf+"/rp_filter", []byte("1"), 0o644); err != nil {
		return fmt.Errorf("set rp_filter: %w", err)
	}
	return configurePeer(pid, peerIf, probes)
}

func configurePeer(pid int, peerIf string, probes int) error {
	ns, err := netns.GetFromPid(pid)
	if err != nil {
		return err
	}
	defer func() { _ = ns.Close() }()
	h, err := netlink.NewHandleAt(ns, unix.NETLINK_ROUTE) // the other families need modules the guest lacks
	if err != nil {
		return err
	}
	defer h.Close()
	for _, name := range []string{"lo", peerIf} {
		l, err := h.LinkByName(name)
		if err != nil {
			return err
		}
		if err := h.LinkSetUp(l); err != nil {
			return err
		}
		if name == "lo" {
			continue
		}
		addrs := []string{peerAddr}
		for i := range probes {
			a := probeAddr(i)
			addrs = append(addrs, net.IP(a[:]).String())
		}
		for _, a := range addrs {
			if err := addAddr(h.AddrAdd, l, a); err != nil {
				return err
			}
		}
	}
	return nil
}

func addAddr(add func(netlink.Link, *netlink.Addr) error, l netlink.Link, ip string) error {
	a, err := netlink.ParseAddr(ip + "/24")
	if err != nil {
		return err
	}
	return add(l, a)
}
