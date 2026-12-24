//! Which entry the programs give a connection that was open before they were attached. A test run of a program looks up
//! sockets in the namespace of the test, so it sees the connections opened here.

use std::{
    fs,
    net::{IpAddr, SocketAddr, TcpListener},
    path::Path,
};

use wafio_host_bpf::{
    FirewallMaps, FirewallProgram,
    abi::{ACTION_ALLOW, ACTION_DROP, ConnKey, ConnVal},
};

use super::{
    super::{super::*, key},
    ACK, INGRESS, PUSH, SYN_ACK, allow_port,
    host::established,
    ports, switched_on,
};
use crate::{
    clock::Now,
    test_support::{lab_programs, passes},
};

const PEERS: [[&str; 2]; 2] = [
    ["192.0.2.10", "198.51.100.10"],
    ["2001:db8::1", "2001:db8::2"],
];

struct Programs {
    program: FirewallProgram,
    maps: FirewallMaps,
}

impl Programs {
    /// Attached mid-session: enabled, with connection tracking and no port policy. `None` outside the lab VM.
    fn new(pins: &str) -> Option<Self> {
        let (program, mut maps) = lab_programs(&Path::new("/sys/fs/bpf").join(pins))?;
        switched_on(&mut maps, false);
        Some(Self { program, maps })
    }

    fn passes(&self, outbound: bool, from: SocketAddr, to: SocketAddr, flags: u8) -> bool {
        let (from, to) = ((from.ip(), from.port()), (to.ip(), to.port()));
        passes(&self.program, outbound, from, to, (PROTO_TCP, flags))
    }

    fn entry(&self, from: SocketAddr, to: SocketAddr) -> Option<ConnVal> {
        let key: ConnKey = key(&from.to_string(), &to.to_string());
        self.maps.conntrack.get(&key).unwrap()
    }

    /// `from` to `to` is recorded as opened by this host, and nothing for the other direction.
    fn assert_host_opened(&self, from: SocketAddr, to: SocketAddr) {
        let opened = self.entry(from, to);
        assert!(
            opened.is_some_and(|value| value.flags_seen & CONN_OUTBOUND != 0),
            "{from} to {to}: {opened:?}"
        );
        assert_eq!(self.entry(to, from), None, "{from} to {to}");
    }
}

fn address(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().unwrap(), port)
}

#[test]
fn a_connection_to_a_listener_stays_inbound_under_an_egress_deny() {
    for v6 in [false, true] {
        let loopback = established(v6);
        let Some(mut lab) = Programs::new(&format!("wafio-adopt-inbound-{v6}")) else {
            return;
        };
        let server = SocketAddr::new(loopback.host, loopback.server_port);
        let client = SocketAddr::new(loopback.host, loopback.client_port);
        // The first packet the programs see is the reply of the host.
        assert!(lab.passes(true, server, client, PUSH));
        let inbound = lab.entry(client, server).expect("an inbound entry");
        assert_eq!(inbound.flags_seen & (CONN_OUTBOUND | CONN_REPLY), 0);
        assert_ne!(inbound.flags_seen & CONN_VERIFIED, 0);
        assert_eq!(inbound.tcp_state, 1);
        assert_eq!(lab.entry(server, client), None);
        // A plain ACK of the client does not turn the entry into one of replies.
        assert!(lab.passes(false, client, server, ACK));
        let inbound = lab.entry(client, server).unwrap();
        assert_eq!(inbound.flags_seen & (CONN_OUTBOUND | CONN_REPLY), 0);

        ports(&mut lab.maps, [ACTION_DROP, ACTION_DROP], &[]);
        allow_port(&mut lab.maps, loopback.server_port, PROTO_TCP, INGRESS);
        assert!(
            lab.passes(true, server, client, PUSH),
            "the session goes on"
        );
        assert!(
            lab.passes(false, client, server, ACK),
            "the session goes on"
        );
    }
}

#[test]
fn an_ack_from_a_listening_port_without_a_connection_is_not_adopted() {
    for (v6, [local, remote]) in [false, true].into_iter().zip(PEERS) {
        let loopback = established(v6);
        let Some(mut lab) = Programs::new(&format!("wafio-adopt-forged-{v6}")) else {
            return;
        };
        ports(&mut lab.maps, [ACTION_ALLOW, ACTION_DROP], &[]);
        let port = loopback.server_port;
        let here = SocketAddr::new(loopback.host, port);
        let other_client = SocketAddr::new(loopback.host, loopback.client_port + 1);
        for (from, to, flags) in [
            (address(local, port), address(remote, 50000), PUSH),
            (here, other_client, ACK),
        ] {
            assert!(!lab.passes(true, from, to, flags), "{from} to {to}");
            assert_eq!(lab.entry(to, from), None, "{from} to {to}");
        }
    }
}

#[test]
fn the_hosts_own_connection_stays_one_it_opened() {
    for v6 in [false, true] {
        let loopback = established(v6);
        let Some(mut lab) = Programs::new(&format!("wafio-adopt-outbound-{v6}")) else {
            return;
        };
        let server = SocketAddr::new(loopback.host, loopback.server_port);
        let client = SocketAddr::new(loopback.host, loopback.client_port);
        assert!(lab.passes(true, client, server, PUSH), "no port policy");
        lab.assert_host_opened(client, server);
        ports(&mut lab.maps, [ACTION_ALLOW, ACTION_DROP], &[]);
        assert!(!lab.passes(true, client, server, PUSH), "egress deny");
    }
}

#[test]
fn a_mid_flow_packet_without_a_listener_is_of_a_connection_the_host_opened() {
    for (v6, [local, remote]) in [false, true].into_iter().zip(PEERS) {
        let free = TcpListener::bind("[::]:0").unwrap().local_addr().unwrap();
        let Some(mut lab) = Programs::new(&format!("wafio-adopt-unheard-{v6}")) else {
            return;
        };
        let table = fs::read_to_string("/proc/net/tcp6").unwrap();
        let listening = table.lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let port = format!(":{:04X}", free.port());
            fields.len() > 3 && fields[1].ends_with(&port) && fields[3] == "0A"
        });
        assert!(!listening, "the port is still in use");
        let (from, to) = (address(local, free.port()), address(remote, 50000));
        assert!(lab.passes(true, from, to, PUSH), "no port policy");
        lab.assert_host_opened(from, to);
        ports(&mut lab.maps, [ACTION_ALLOW, ACTION_DROP], &[]);
        assert!(!lab.passes(true, from, to, PUSH), "egress deny");
    }
}

#[test]
fn a_listener_adopts_a_plain_ack_only() {
    let loopback = established(false);
    let server = SocketAddr::new(loopback.host, loopback.server_port);
    let client = SocketAddr::new(loopback.host, loopback.client_port);
    for (flags, passing, adopted) in [
        (PUSH, true, true),
        (SYN_ACK, false, false),
        (0x11, false, false),
        (0x14, true, false),
    ] {
        let Some(mut lab) = Programs::new(&format!("wafio-adopt-flags-{flags}")) else {
            return;
        };
        ports(&mut lab.maps, [ACTION_ALLOW, ACTION_DROP], &[]);
        assert_eq!(
            lab.passes(true, server, client, flags),
            passing,
            "{flags:#x}"
        );
        assert_eq!(lab.entry(client, server).is_some(), adopted, "{flags:#x}");
    }
}

/// Another CPU may write a timestamp after this run read the clock: up to a second ahead counts as fresh.
#[test]
fn a_timestamp_counts_up_to_a_second_ahead() {
    for (ahead, fresh) in [(500_000_000, true), (5_000_000_000, false)] {
        let Some(mut lab) = Programs::new(&format!("wafio-adopt-ahead-{fresh}")) else {
            return;
        };
        let [local, remote] = PEERS[0];
        let value = |flags_seen| ConnVal {
            last_seen_ns: Now::read().ktime + ahead,
            tcp_state: 1,
            flags_seen,
            ..ConnVal::default()
        };
        // The answer of the host to a client.
        ports(&mut lab.maps, [ACTION_ALLOW, ACTION_DROP], &[]);
        let inbound = key(&format!("{remote}:50000"), &format!("{local}:22"));
        let accepted = value(ACK as u32 | CONN_VERIFIED);
        lab.maps.conntrack.insert(&inbound, &accepted).unwrap();
        let answer = lab.passes(true, address(local, 22), address(remote, 50000), PUSH);
        assert_eq!(answer, fresh, "the host's answer, {ahead} ns ahead");
        // The answer of a server to the host.
        ports(&mut lab.maps, [ACTION_DROP, ACTION_ALLOW], &[]);
        let outbound = key(&format!("{local}:40000"), &format!("{remote}:443"));
        let opened = value(CONN_OUTBOUND);
        lab.maps.conntrack.insert(&outbound, &opened).unwrap();
        let answer = lab.passes(false, address(remote, 443), address(local, 40000), ACK);
        assert_eq!(answer, fresh, "the server's answer, {ahead} ns ahead");
        assert!(lab.maps.conntrack.get(&outbound).unwrap().is_some());
    }
}
