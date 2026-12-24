//go:build linux

package ebpf

import (
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
)

// Routes name the bond, bridge or VLAN above the interface; a container's
// bridge is not above it.
func TestLinkStack(t *testing.T) {
	attrs := func(name string, index, master, parent int) netlink.LinkAttrs {
		return netlink.LinkAttrs{Name: name, Index: index, MasterIndex: master, ParentIndex: parent}
	}
	links := []netlink.Link{
		&netlink.Vlan{LinkAttrs: attrs("bond0.7", 6, 7, 5)},
		&netlink.Bridge{LinkAttrs: attrs("vmbr7", 7, 0, 0)},
		&netlink.Device{LinkAttrs: attrs("eno1", 2, 5, 0)},
		&netlink.Device{LinkAttrs: attrs("eno2", 3, 5, 0)},
		&netlink.Device{LinkAttrs: attrs("eno3", 4, 0, 0)},
		&netlink.Bond{LinkAttrs: attrs("bond0", 5, 0, 0)},
		&netlink.Bridge{LinkAttrs: attrs("docker0", 8, 0, 0)},
		&netlink.Veth{LinkAttrs: attrs("veth1", 9, 8, 2)}, // the index of its peer is one of another namespace
	}
	for index, want := range map[int]map[int]bool{
		2: {2: true, 5: true, 6: true, 7: true},
		4: {4: true},
		5: {5: true, 6: true, 7: true},
		9: {9: true, 8: true},
	} {
		if got := linkStack(index, links); !reflect.DeepEqual(got, want) {
			t.Errorf("above %d: %v, want %v", index, got, want)
		}
	}
}
