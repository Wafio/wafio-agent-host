use std::os::fd::AsFd;

use super::*;

fn qdisc(interface: i32, parent: TcHandle, kind: &str) -> TcMessage {
    let header = TcHeader {
        index: interface,
        parent,
        ..TcHeader::default()
    };
    TcMessage::from_parts(header, vec![TcAttribute::Kind(kind.to_owned())])
}

#[test]
fn only_the_qdisc_of_this_interface_counts() {
    let elsewhere = || qdisc(3, TcHandle::CLSACT, "ingress");
    let root = || qdisc(2, TcHandle::ROOT, "mq");
    let place = |listed: Vec<TcMessage>| clsact_place(listed.into_iter(), 2);

    assert_eq!(place(vec![elsewhere(), root()]), Qdisc::Absent);
    assert_eq!(
        place(vec![elsewhere(), qdisc(2, TcHandle::CLSACT, "clsact")]),
        Qdisc::Clsact
    );
    assert_eq!(
        place(vec![root(), qdisc(2, TcHandle::CLSACT, "ingress")]),
        Qdisc::Other("ingress".to_owned())
    );
}

#[test]
fn an_added_filter_holds_the_protocol_in_network_order() {
    let stdin = std::io::stdin();
    let filter = NewFilter {
        name: "wafio_ingress",
        handle: 0x5741_4649,
        priority: 1,
        program: stdin.as_fd(),
    };

    let message = add_message(7, Hook::Ingress, &filter).unwrap();

    assert_eq!(message.header.index, 7);
    assert_eq!(u32::from(message.header.handle), 0x5741_4649);
    assert_eq!(u32::from(message.header.parent), 0xffff_fff2);
    assert_eq!(message.header.info, 0x0001_0000 | u32::from(3_u16.to_be()));
}

#[test]
fn a_listed_filter_keeps_its_name_program_and_priority() {
    let header = filter_header(7, Hook::Egress, 0x5741_464a, 0x0001_0300);
    let options = [
        TcFilterBpfOption::ProgName("wafio_egress".to_owned()),
        TcFilterBpfOption::ProgId(41),
    ];
    let attributes = vec![
        TcAttribute::Kind("bpf".to_owned()),
        TcAttribute::Options(options.into_iter().map(TcOption::Bpf).collect()),
    ];

    let filter = listed_filter(TcMessage::from_parts(header, attributes));

    assert_eq!(filter.handle, 0x5741_464a);
    assert_eq!(filter.priority(), 1);
    assert_eq!(filter.name.as_deref(), Some("wafio_egress"));
    assert_eq!(filter.program_id, Some(41));
}

#[test]
fn a_removal_names_the_whole_filter_and_refuses_one_without_a_priority() {
    let listed = |info| Filter {
        handle: 9,
        info,
        name: None,
        program_id: None,
    };

    let message = remove_message(7, Hook::Egress, &listed(0x0002_0300)).unwrap();
    assert_eq!(message.header.info, 0x0002_0300);
    assert_eq!(u32::from(message.header.handle), 9);
    assert_eq!(u32::from(message.header.parent), 0xffff_fff3);

    let error = remove_message(7, Hook::Egress, &listed(0x0300)).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

/// A netlink message of `kind` with `payload`, padded as the kernel pads it.
fn packet(kind: u16, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(16 + payload.len()).unwrap();
    let mut packet = length.to_ne_bytes().to_vec();
    packet.extend(kind.to_ne_bytes());
    packet.extend([0; 10]);
    packet.extend(payload);
    packet.resize(packet.len().next_multiple_of(4), 0);
    packet
}

#[test]
fn a_dump_is_answered_from_the_headers_alone() {
    let (filter, done, failed) = (44, 3, 2);
    // Nothing of this payload is a filter the decoder knows.
    let unreadable = packet(filter, &[0xff; 7]);
    let end = packet(done, &[0; 4]);

    assert_eq!(raw::read(&unreadable).unwrap(), Some(true));
    assert_eq!(raw::read(&end).unwrap(), Some(false));
    assert_eq!(raw::read(&[]).unwrap(), None);
    assert_eq!(
        raw::read(&[packet(1, b"skip"), unreadable].concat()).unwrap(),
        Some(true)
    );

    let error = raw::read(&packet(failed, &(-19_i32).to_ne_bytes())).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(19));
    assert!(raw::read(&[0; 8]).is_err(), "a truncated header");
}
