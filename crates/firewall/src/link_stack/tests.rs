//! Which interfaces are above the attached one.

use netlink_packet_route::link::InfoKind;

use super::*;

fn link(index: u32, master: Option<u32>, vlan_of: Option<u32>) -> Link {
    Link {
        index,
        master,
        vlan_of,
        ..Link::default()
    }
}

/// Routes name the bond, bridge or VLAN above the interface; a container's bridge is not above it.
#[test]
fn a_stack_has_the_masters_above_and_their_vlans() {
    let links = [
        link(6, Some(7), Some(5)), // bond0.7 in vmbr7
        link(7, None, None),
        link(2, Some(5), None), // eno1 in bond0
        link(3, Some(5), None),
        link(4, None, None),
        link(5, None, None),
        link(8, None, None), // docker0
        link(9, Some(8), None),
    ];
    for (index, above) in [
        (2, vec![2, 5, 6, 7]),
        (4, vec![4]),
        (5, vec![5, 6, 7]),
        (9, vec![8, 9]),
    ] {
        assert_eq!(stack(index, &links), BTreeSet::from_iter(above), "{index}");
    }
}

#[test]
fn only_a_vlan_counts_what_it_is_on() {
    let mut message = LinkMessage::default();
    message.header.index = 9;
    message.attributes = vec![
        LinkAttribute::IfName("veth1".to_owned()),
        LinkAttribute::Controller(8),
        LinkAttribute::Link(2),
        LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Veth)]),
    ];
    let veth = link_of(&message);
    assert_eq!(
        (veth.name.as_str(), veth.master, veth.vlan_of),
        ("veth1", Some(8), None)
    );
    message.attributes[3] = LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Vlan)]);
    assert_eq!(link_of(&message).vlan_of, Some(2));
}
