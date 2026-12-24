use std::{
    collections::BTreeSet,
    fs,
    net::{IpAddr, SocketAddr},
};

use wafio_host_bpf::{
    Map,
    abi::{
        ACTION_DROP, Be16, CONN_ESTABLISHED, CONN_HOST_ACKED, CONN_RESET, GlobalConfig, IpKey,
        IpListVal, PortPolicyConfig, PortPolicyKey, PortPolicyVal,
    },
    fake::{FakeMap, firewall_maps},
};

use super::{conntrack::Route, *};
use crate::{
    Firewall,
    test_support::{attach, settings},
};

mod kernel;

const NOW: u64 = 1_000_000_000_000;

fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend((4 + value.len() as u16).to_ne_bytes());
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

fn nested(kind: u16, children: &[Vec<u8>]) -> Vec<u8> {
    attr(kind | 0x8000, &children.concat())
}

/// A message of the table's dump, without its netlink header.
pub(crate) fn ct_message(
    orig: [&str; 2],
    reply: [&str; 2],
    proto: u8,
    state: u8,
    status: u32,
) -> Vec<u8> {
    let tuple = |kind, ends: [&str; 2]| {
        let [src, dst] = ends.map(|end| end.parse::<SocketAddr>().unwrap());
        let address = |kind4: u16, kind6: u16, ip: IpAddr| match ip {
            IpAddr::V4(v4) => attr(kind4, &v4.octets()),
            IpAddr::V6(v6) => attr(kind6, &v6.octets()),
        };
        nested(
            kind,
            &[
                nested(1, &[address(1, 3, src.ip()), address(2, 4, dst.ip())]),
                nested(
                    2,
                    &[
                        attr(1, &[proto]),
                        attr(2, &src.port().to_be_bytes()),
                        attr(3, &dst.port().to_be_bytes()),
                    ],
                ),
            ],
        )
    };
    let family = if orig[0].starts_with('[') { 10 } else { 2 };
    [
        vec![family, 0, 0, 0],
        tuple(1, orig),
        tuple(2, reply),
        attr(3, &status.to_be_bytes()),
        nested(4, &[nested(1, &[attr(1, &[state])])]),
    ]
    .concat()
}

fn key(src: &str, dst: &str) -> ConnKey {
    let [src, dst] = [src, dst].map(|end| end.parse::<SocketAddr>().unwrap());
    ConnKey {
        src: IpKey::from(src.ip()),
        dst: IpKey::from(dst.ip()),
        src_port: Be16::from(src.port()),
        dst_port: Be16::from(dst.port()),
        proto: PROTO_TCP,
        ..ConnKey::default()
    }
}

#[test]
fn only_a_tcp_connection_that_both_sides_use_is_taken() {
    let orig = ["172.17.0.2:40000", "203.0.113.9:443"];
    let reply = ["203.0.113.9:443", "198.51.100.1:50000"];
    for (name, proto, state, status, closing) in [
        ("established", 6, 3, 0x18e, Some(false)),
        ("one side closed", 6, 4, 0x18e, Some(true)),
        ("close wait", 6, 5, 0x18e, Some(true)),
        ("never answered", 6, 3, 0x188, None),
        ("answered once", 6, 3, 0x18a, None),
        ("handshake", 6, 2, 0x18a, None),
        ("time wait", 6, 7, 0x18e, None),
        ("udp", 17, 3, 0x18e, None),
    ] {
        let flow = conntrack::parse(&ct_message(orig, reply, proto, state, status));
        assert_eq!(flow.map(|flow| flow.closing), closing, "{name}");
    }
    let message = ct_message(orig, reply, 6, 3, 0x18e);
    for cut in 0..message.len() {
        assert!(conntrack::parse(&message[..cut]).is_none(), "cut at {cut}");
    }
}

#[test]
fn the_entries_follow_the_side_that_is_behind_the_interface() {
    const WAN: u32 = 2;
    let mut route = |to: IpKey| {
        let address = to.address().unwrap();
        let here = ["198.51.100.1", "2001:db8::1"];
        let private = match address {
            IpAddr::V4(v4) => v4.is_private(),
            IpAddr::V6(v6) => v6.is_unique_local(),
        };
        if here.contains(&address.to_string().as_str()) {
            Route {
                link: 1,
                local: true,
            }
        } else {
            Route {
                link: if private { 5 } else { WAN },
                local: false,
            }
        }
    };
    let out = |src, dst| Entry {
        key: key(src, dst),
        mark: CONN_OUTBOUND,
    };
    let inbound = |src, dst| Entry {
        key: key(src, dst),
        mark: CONN_VERIFIED | CONN_HOST_ACKED,
    };
    let cases = [
        (
            "container behind the host address",
            ["172.17.0.2:40000", "203.0.113.9:443"],
            ["203.0.113.9:443", "198.51.100.1:50000"],
            vec![out("198.51.100.1:50000", "203.0.113.9:443")],
        ),
        (
            "published port",
            ["203.0.113.9:40000", "198.51.100.1:8080"],
            ["172.17.0.2:80", "203.0.113.9:40000"],
            vec![inbound("203.0.113.9:40000", "198.51.100.1:8080")],
        ),
        (
            "routed guest, out",
            ["[fd00::2]:40000", "[2001:db8::9]:443"],
            ["[2001:db8::9]:443", "[fd00::2]:40000"],
            vec![out("[fd00::2]:40000", "[2001:db8::9]:443")],
        ),
        (
            "routed guest, in",
            ["[2001:db8::9]:40000", "[fd00::2]:80"],
            ["[fd00::2]:80", "[2001:db8::9]:40000"],
            vec![inbound("[2001:db8::9]:40000", "[fd00::2]:80")],
        ),
        (
            "port redirected on this host",
            ["203.0.113.9:40000", "198.51.100.1:80"],
            ["198.51.100.1:8080", "203.0.113.9:40000"],
            vec![inbound("203.0.113.9:40000", "198.51.100.1:80")],
        ),
        (
            "in and out through the interface",
            ["203.0.113.9:40000", "198.51.100.1:80"],
            ["203.0.113.77:80", "198.51.100.1:50000"],
            vec![
                out("198.51.100.1:50000", "203.0.113.77:80"),
                inbound("203.0.113.9:40000", "198.51.100.1:80"),
            ],
        ),
        (
            "router on one interface",
            ["203.0.113.9:40000", "203.0.113.77:80"],
            ["203.0.113.77:80", "203.0.113.9:40000"],
            vec![out("203.0.113.9:40000", "203.0.113.77:80")],
        ),
        (
            "accepted by this host",
            ["203.0.113.9:40000", "198.51.100.1:22"],
            ["198.51.100.1:22", "203.0.113.9:40000"],
            vec![],
        ),
        (
            "opened by this host",
            ["198.51.100.1:40000", "203.0.113.9:443"],
            ["203.0.113.9:443", "198.51.100.1:40000"],
            vec![],
        ),
        (
            "between two containers",
            ["172.17.0.3:40000", "198.51.100.1:8080"],
            ["172.17.0.2:80", "172.17.0.1:40000"],
            vec![],
        ),
    ];
    for (name, orig, reply, want) in cases {
        let flow = conntrack::parse(&ct_message(orig, reply, 6, 3, 0x18e)).unwrap();
        let entries = flow.entries(&BTreeSet::from([WAN]), &mut route);
        assert_eq!(entries, want, "{name}");
    }
}

/// An address as `/proc/net/tcp` writes it.
fn proc_address(text: &str) -> String {
    let bytes = match text.parse::<IpAddr>().unwrap() {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    let words = bytes.chunks(4).map(|word| {
        let word = <[u8; 4]>::try_from(word).unwrap();
        format!("{:08X}", u32::from_ne_bytes(word))
    });
    words.collect()
}

#[test]
fn the_connections_of_proc_are_those_neither_listening_nor_closed() {
    let (v4, peer4) = (proc_address("198.51.100.1"), proc_address("203.0.113.9"));
    let (v6, peer6) = (proc_address("2001:db8::1"), proc_address("2001:db8::9"));
    let (mapped, mapped_peer) = (
        proc_address("::ffff:198.51.100.1"),
        proc_address("::ffff:203.0.113.9"),
    );
    let rest = " 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0000000000000000";
    let short = &peer4[..6];
    let content = format!(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
         0: {v4}:0016 00000000:0000 0A{rest}\n\
         1: {v4}:9C40 {peer4}:01BB 01{rest}\n\
         2: {v4}:9C41 {peer4}:01BB 06{rest}\n\
         3: {v4}:9C42 {peer4}:01BB 08{rest}\n\
         4: {mapped}:9C43 {mapped_peer}:01BB 01{rest}\n\
         5: {v6}:9C44 {peer6}:01BB 04{rest}\n\
         6: {v4}:9C45 {short}:01BB 01{rest}\n\
         7: {v4}:9C46 {peer4} 01{rest}\n"
    );
    let mut got = Vec::new();
    host_sockets::parse(content.as_bytes(), &mut |key| got.push(key)).unwrap();
    assert_eq!(
        got,
        [
            key("198.51.100.1:40000", "203.0.113.9:443"),
            key("198.51.100.1:40002", "203.0.113.9:443"),
            key("198.51.100.1:40003", "203.0.113.9:443"),
            key("[2001:db8::1]:40004", "[2001:db8::9]:443"),
        ]
    );
}

/// The firewall on, TCP in and out only on port 443.
fn only_443() -> FirewallMaps {
    let mut maps = firewall_maps();
    let config = GlobalConfig {
        enabled: 1,
        ..GlobalConfig::default()
    };
    maps.config.insert(&0, &config).unwrap();
    let ports = PortPolicyConfig {
        enabled: 1,
        default_ingress: ACTION_DROP,
        default_egress: ACTION_DROP,
        ..PortPolicyConfig::default()
    };
    maps.port_policy_config.insert(&0, &ports).unwrap();
    let https = PortPolicyKey {
        port: 443,
        proto: PROTO_TCP,
        direction: 2,
    };
    maps.port_policy
        .insert(&https, &PortPolicyVal::default())
        .unwrap();
    maps
}

fn client(port: u16) -> ConnKey {
    key("203.0.113.9:40000", &format!("198.51.100.1:{port}"))
}

fn to_server(port: u16) -> ConnKey {
    key("198.51.100.1:50000", &format!("203.0.113.9:{port}"))
}

fn tracked(first_seen_ns: u64, flags_seen: u32) -> ConnVal {
    ConnVal {
        first_seen_ns,
        last_seen_ns: first_seen_ns + 1,
        tcp_state: CONN_ESTABLISHED,
        flags_seen,
        ..ConnVal::default()
    }
}

/// Judges one forwarded connection against the maps and the earlier table.
fn judged(
    maps: &mut FirewallMaps,
    entry: (ConnKey, u32),
    closing: bool,
    earlier: &FakeMap<ConnKey, ConnVal>,
) -> Count {
    let policy = FlowPolicy::read(maps, NOW, false).unwrap();
    let mut count = Count::default();
    let (key, mark) = entry;
    let earlier: &Table = earlier;
    let entry = Entry { key, mark };
    judge(
        maps,
        &policy,
        NOW,
        entry,
        closing,
        Some(earlier),
        &mut count,
    );
    count
}

const IN: u32 = CONN_VERIFIED | CONN_HOST_ACKED;
const TAKEN: Count = Count {
    taken: 1,
    refused: 0,
    unseen: 0,
};
const REFUSED: Count = Count {
    taken: 0,
    refused: 1,
    unseen: 0,
};

fn held(maps: &FirewallMaps, key: &ConnKey) -> Option<ConnVal> {
    maps.conntrack.get(key).unwrap()
}

#[test]
fn a_connection_the_host_forwards_out_is_written_and_never_over_another() {
    let (mut maps, earlier) = (only_443(), FakeMap::new(8));
    let count = judged(&mut maps, (to_server(443), CONN_OUTBOUND), false, &earlier);
    assert_eq!(count, TAKEN);
    let written = ConnVal {
        first_seen_ns: NOW,
        last_seen_ns: NOW,
        tcp_state: CONN_ESTABLISHED,
        flags_seen: CONN_OUTBOUND,
        ..ConnVal::default()
    };
    assert_eq!(held(&maps, &to_server(443)), Some(written));
    let count = judged(&mut maps, (to_server(443), CONN_OUTBOUND), true, &earlier);
    assert_eq!(count, Count::default());
    assert_eq!(held(&maps, &to_server(443)), Some(written));
}

#[test]
fn an_inbound_entry_needs_the_programs_to_have_accepted_the_connection() {
    let (mut maps, mut earlier) = (only_443(), FakeMap::new(8));
    let count = judged(&mut maps, (client(443), IN), false, &earlier);
    assert_eq!(
        count,
        Count {
            unseen: 1,
            ..Count::default()
        }
    );
    assert_eq!(held(&maps, &client(443)), None);

    // Seen only as replies: not accepted.
    earlier
        .insert(&client(443), &tracked(7, CONN_VERIFIED | CONN_REPLY))
        .unwrap();
    assert_eq!(
        judged(&mut maps, (client(443), IN), false, &earlier).unseen,
        1
    );

    earlier
        .insert(&client(443), &tracked(7, CONN_VERIFIED))
        .unwrap();
    let answers = conntrack::reverse(&client(443));
    maps.conntrack
        .insert(&answers, &tracked(9, CONN_OUTBOUND))
        .unwrap();
    assert_eq!(judged(&mut maps, (client(443), IN), true, &earlier), TAKEN);
    let taken = held(&maps, &client(443)).unwrap();
    // The age of the connection is that of this start, the last use that of the client.
    assert_eq!(
        (taken.first_seen_ns, taken.last_seen_ns, taken.tcp_state),
        (NOW, 8, CONN_FIN)
    );
    assert_eq!(taken.flags_seen, IN);
    assert_eq!(held(&maps, &answers), None);
}

#[test]
fn a_reset_connection_stays_reset() {
    let (mut maps, mut earlier) = (only_443(), FakeMap::new(8));
    let reset = ConnVal {
        tcp_state: CONN_RESET,
        ..tracked(7, CONN_VERIFIED)
    };
    earlier.insert(&client(443), &reset).unwrap();
    judged(&mut maps, (client(443), IN), true, &earlier);
    assert_eq!(held(&maps, &client(443)).unwrap().tcp_state, CONN_RESET);
}

#[test]
fn a_connection_the_policy_refuses_ends() {
    let (mut maps, mut earlier) = (only_443(), FakeMap::new(8));
    earlier
        .insert(&client(22), &tracked(7, CONN_VERIFIED))
        .unwrap();
    let answers = conntrack::reverse(&client(22));
    maps.conntrack
        .insert(&answers, &tracked(9, CONN_OUTBOUND))
        .unwrap();
    assert_eq!(
        judged(&mut maps, (client(22), IN), false, &earlier),
        REFUSED
    );
    assert_eq!(held(&maps, &client(22)), Some(refused_value(NOW)));
    assert_eq!(held(&maps, &answers), None);

    let count = judged(&mut maps, (to_server(22), CONN_OUTBOUND), false, &earlier);
    assert_eq!(count, REFUSED);
    assert_eq!(held(&maps, &to_server(22)), None);

    // A jail that landed since the start refuses like a rule.
    let jailed = IpKey::from("203.0.113.9".parse::<IpAddr>().unwrap());
    maps.jail.insert(&jailed, &IpListVal::default()).unwrap();
    assert_eq!(
        judged(&mut maps, (client(443), IN), false, &earlier),
        REFUSED
    );
}

fn firewall(maps: FirewallMaps) -> Firewall {
    let firewall = Firewall::from_maps(maps, settings(), None);
    attach(&firewall, 1);
    firewall
}

fn with_maps<T>(firewall: &Firewall, work: impl FnOnce(&mut FirewallMaps) -> T) -> T {
    firewall.with_up(|up| work(&mut up.dataplane.maps)).unwrap()
}

#[test]
fn a_start_drops_what_the_policy_would_not_let_open() {
    let syn = TCP_SYN | CONN_VERIFIED;
    let host_udp = ConnKey {
        proto: PROTO_UDP,
        ..to_server(53)
    };
    let inbound_udp = ConnKey {
        proto: PROTO_UDP,
        ..client(53)
    };
    let mut maps = only_443();
    let table = &mut maps.conntrack;
    table.insert(&client(22), &tracked(7, syn)).unwrap();
    table.insert(&client(443), &tracked(7, syn)).unwrap();
    // Open before this start, or made by replies: not an opening of this start.
    table.insert(&client(80), &tracked(7, 0)).unwrap();
    table
        .insert(&client(81), &tracked(7, syn | CONN_REPLY))
        .unwrap();
    table
        .insert(&to_server(22), &tracked(7, CONN_OUTBOUND))
        .unwrap();
    table
        .insert(&to_server(23), &tracked(7, CONN_OUTBOUND))
        .unwrap();
    table.insert(&host_udp, &tracked(7, CONN_OUTBOUND)).unwrap();
    let flows = maps.conntrack_in.as_mut().unwrap();
    flows.insert(&inbound_udp, &tracked(7, 0)).unwrap();
    let mut earlier = FakeMap::new(8);
    earlier
        .insert(&to_server(23), &tracked(3, CONN_OUTBOUND))
        .unwrap();

    let firewall = firewall(maps);
    let earlier: &Table = &earlier;
    firewall.drop_refused(Some(earlier)).unwrap();

    with_maps(&firewall, |maps| {
        let refused = held(maps, &client(22)).unwrap();
        assert_eq!(refused.last_seen_ns, NEVER_FRESH);
        assert_eq!(refused.flags_seen, 0);
        for kept in [client(443), client(80), client(81)] {
            assert_eq!(held(maps, &kept).unwrap().first_seen_ns, 7, "{kept:?}");
        }
        assert_eq!(held(maps, &to_server(22)), None);
        assert_eq!(held(maps, &host_udp), None);
        // The host opened it: it meets the egress policy from here on.
        let opened = held(maps, &to_server(23)).unwrap();
        assert_eq!(opened.flags_seen, CONN_OUTBOUND);
        assert_eq!(opened.last_seen_ns, NEVER_FRESH);
        let flows = maps.conntrack_in.as_ref().unwrap();
        assert_eq!(flows.get(&inbound_udp).unwrap(), None);
    });
}

#[test]
fn a_start_keeps_what_the_host_opened() {
    let proc = tempfile::tempdir().unwrap();
    let net = proc.path().join("thread-self/net");
    fs::create_dir_all(&net).unwrap();
    let (here, there) = (proc_address("198.51.100.1"), proc_address("203.0.113.9"));
    let content =
        format!("header\n0: {here}:C350 {there}:01BB 01\n1: {here}:C350 {there}:0017 01\n");
    fs::write(net.join("tcp"), content).unwrap();
    let mut maps = only_443();
    let answers = conntrack::reverse(&to_server(443));
    maps.conntrack.insert(&answers, &tracked(9, 0)).unwrap();
    let mut earlier = FakeMap::new(8);
    earlier
        .insert(&to_server(443), &tracked(3, CONN_OUTBOUND))
        .unwrap();

    let firewall = firewall(maps);
    let earlier: &Table = &earlier;
    firewall
        .keep_host_opened(Some(earlier), proc.path())
        .unwrap();

    with_maps(&firewall, |maps| {
        let opened = held(maps, &to_server(443)).unwrap();
        assert_eq!(opened.flags_seen, CONN_OUTBOUND);
        assert_eq!(opened.last_seen_ns, NEVER_FRESH);
        assert_eq!(held(maps, &answers), None);
        // The earlier table does not know who opened this one.
        assert_eq!(held(maps, &to_server(23)), None);
    });
}

#[test]
fn a_take_over_on_a_firewall_that_is_down_does_nothing() {
    let firewall = Firewall::new(settings(), None);
    firewall.take_over_forwarded(Instant::now() + TAKEOVER_LIMIT);
    assert!(!firewall.is_running());
}
