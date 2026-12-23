//! The subnet of an interface address.

use netlink_packet_route::address::{AddressAttribute, AddressMessage};

use super::*;

fn message(length: u8, attributes: Vec<AddressAttribute>) -> AddressMessage {
    let mut message = AddressMessage::default();
    message.header.prefix_len = length;
    message.attributes = attributes;
    message
}

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn subnet(length: u8, attributes: Vec<AddressAttribute>) -> Option<String> {
    subnet_of(&message(length, attributes)).map(|subnet| subnet.to_string())
}

#[test]
fn an_address_gives_its_subnet_and_loopback_none() {
    let own = |text| vec![AddressAttribute::Address(address(text))];
    assert_eq!(
        subnet(24, own("198.51.100.10")).as_deref(),
        Some("198.51.100.0/24")
    );
    assert_eq!(subnet(64, own("fe80::1")).as_deref(), Some("fe80::/64"));
    assert_eq!(subnet(8, own("127.0.0.1")), None);
    assert_eq!(subnet(128, own("::1")), None);
}

#[test]
fn the_local_address_of_a_point_to_point_link_is_the_subnet_not_the_peer() {
    let attributes = vec![
        AddressAttribute::Address(address("10.9.0.1")),
        AddressAttribute::Local(address("10.8.0.2")),
    ];
    assert_eq!(subnet(24, attributes).as_deref(), Some("10.8.0.0/24"));
}

#[test]
fn an_unknown_interface_is_an_error_not_an_empty_list() {
    assert!(of_interface("wafio-none0").is_err());
    assert!(of_interface("").is_err());
}
