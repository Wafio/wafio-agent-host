//go:build linux

package ebpf

import (
	"errors"
	"net"

	"github.com/vishvananda/netlink"
)

// linkStack returns the interface index and the ones above it whose packets pass
// it: the bond or bridge it is a member of, a VLAN on any of them. Routes and
// addresses name only the upper ones.
func linkStack(index int, links []netlink.Link) map[int]bool {
	stack := map[int]bool{index: true}
	for grown := true; grown; {
		grown = false
		for _, l := range links {
			a := l.Attrs()
			upper := 0
			switch {
			case stack[a.Index]:
				upper = a.MasterIndex
			case l.Type() == "vlan" && stack[a.ParentIndex]:
				upper = a.Index
			}
			if upper != 0 && !stack[upper] {
				stack[upper], grown = true, true
			}
		}
	}
	return stack
}

// linksOver is linkStack over the interfaces of this host.
func linksOver(index int) (map[int]bool, error) {
	var links []netlink.Link
	var err error
	// A change of any interface interrupts the listing.
	for range 5 {
		if links, err = netlink.LinkList(); !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	return linkStack(index, links), nil
}

// StackAddrs returns the addresses of an interface and of the ones above it
// (linkStack).
func StackAddrs(name string) ([]net.Addr, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	stack, err := linksOver(ifc.Index)
	if err != nil {
		return nil, err
	}
	var all []net.Addr
	for index := range stack {
		ifc, err := net.InterfaceByIndex(index)
		if err != nil {
			return nil, err
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil, err
		}
		all = append(all, addrs...)
	}
	return all, nil
}
