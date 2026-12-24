//! What a start takes over from the kernel's table and from the programs, and what it leaves alone.

use std::{path::Path, time::Instant};

use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
use wafio_host_bpf::{
    Map, MapError,
    abi::{ACTION_DROP, CONN_REPLY, PortPolicyConfig},
};

use super::{
    super::{super::*, key},
    ACK, EGRESS, IN, INGRESS, Restart, SYN_ACK, allow_port, block,
    host::{Network, add_to_table, logged},
    ports, switched_on,
};
use crate::{clock::Now, flow_policy::accepted};

/// What an entry has to be: its connection state and marks, or nothing.
type Want = (&'static str, ConnKey, Option<(u32, u32)>);

/// The connections of the kernel's table and of the earlier one, with what the take-over has to make of them.
struct Table<'a> {
    restart: &'a mut Restart,
    wants: Vec<Want>,
}

impl Table<'_> {
    /// A client of the published port `port`, accepted by the run before.
    fn client(
        &mut self,
        what: &'static str,
        from: &str,
        port: u16,
        state: u8,
        want: u32,
    ) -> ConnKey {
        let to = format!("198.51.100.1:{port}");
        add_to_table([from, &to], ["172.17.0.2:80", from], state);
        let client = key(from, &to);
        let value = ConnVal {
            tcp_state: 1,
            flags_seen: CONN_VERIFIED | 0x12,
            ..ConnVal::default()
        };
        self.restart.earlier.insert(&client, &value).unwrap();
        // 0 stands for a refused one.
        let want = if want == 0 { (1, 0) } else { (want, IN) };
        self.wants.push((what, client, Some(want)));
        client
    }

    fn expect(&mut self, what: &'static str, key: ConnKey, want: Option<(u32, u32)>) {
        self.wants.push((what, key, want));
    }
}

/// The clients of a published port: accepted by the run before, refused now, or never accepted.
fn published_ports(table: &mut Table<'_>) {
    table.client("published port", "203.0.113.9:40000", 8080, 3, 1);
    table.client("client closing", "203.0.113.9:40001", 8080, 5, 2);
    table.client("port the policy refuses", "203.0.113.9:40002", 5555, 3, 0);
    table.client("answers may leave", "203.0.113.9:443", 5556, 3, 0);
    table.client("blocked client", "203.0.113.66:40003", 8080, 3, 0);
    let not_accepted = [
        None,
        Some((0, 0x12)),
        Some((0, CONN_VERIFIED | CONN_REPLY | 0x12)),
        Some((0, CONN_OUTBOUND | 0x10)),
        Some((NEVER_FRESH, 0)),
        Some((NEVER_FRESH, CONN_VERIFIED)),
    ];
    for (i, value) in not_accepted.into_iter().enumerate() {
        let from = format!("203.0.113.11:{}", 40000 + i);
        let client = table.client("not accepted", &from, 8080, 3, 1);
        table.wants.pop();
        table.expect("not accepted", client, None);
        table.restart.earlier.remove(&client).unwrap();
        if let Some((last_seen_ns, flags_seen)) = value {
            let value = ConnVal {
                last_seen_ns,
                tcp_state: 1,
                flags_seen,
                ..ConnVal::default()
            };
            table.restart.earlier.insert(&client, &value).unwrap();
        }
    }
}

/// What the host forwards out, and the clients of a routed guest.
fn forwarded(table: &mut Table<'_>) {
    for (port, to) in [(41000, "203.0.113.9:443"), (41001, "203.0.113.9:25")] {
        let guest = format!("172.17.0.2:{port}");
        let host = format!("198.51.100.1:{port}");
        add_to_table([&guest, to], [to, &host], 3);
    }
    let download = key("198.51.100.1:41000", "203.0.113.9:443");
    table.expect("download", download, Some((1, CONN_OUTBOUND)));
    let mail = key("198.51.100.1:41001", "203.0.113.9:25");
    table.expect("server port the policy refuses", mail, None);
    let (from, to) = ("[2001:db8:9::9]:40000", "[fd00::2]:8080");
    add_to_table([from, to], [to, from], 3);
    let guest = key(from, to);
    table.expect("routed IPv6 guest", guest, Some((1, IN)));
    let value = ConnVal {
        tcp_state: 1,
        flags_seen: CONN_VERIFIED,
        ..ConnVal::default()
    };
    table.restart.earlier.insert(&guest, &value).unwrap();
}

/// What the programs wrote between the attach and the policy for connections of the kernel's table.
fn written_meanwhile(table: &mut Table<'_>) -> [ConnKey; 2] {
    let fresh = table.client(
        "accepted since the attach",
        "203.0.113.12:40000",
        8080,
        3,
        1,
    );
    table.restart.earlier.remove(&fresh).unwrap();
    table.restart.wrote(&fresh, 1, IN);
    let live = table.client("with an entry", "203.0.113.9:40004", 8080, 3, 2);
    let value = ConnVal {
        last_seen_ns: Now::read().ktime,
        tcp_state: 2,
        packets: 7,
        flags_seen: IN,
        ..ConnVal::default()
    };
    table.restart.with(|maps| {
        maps.conntrack.insert(&live, &value).unwrap();
    });
    let replaced = table.client("marked as replies", "203.0.113.9:40006", 8080, 3, 1);
    table.restart.wrote(&replaced, 1, IN | CONN_REPLY);
    let unproven = table.client("client came first", "203.0.113.9:40007", 8080, 3, 1);
    table.restart.wrote(&unproven, 1, CONN_REPLY | 0x10);
    let crossed = table.client(
        "refused, taken for one of the host",
        "203.0.113.10:443",
        5557,
        3,
        0,
    );
    table.restart.wrote(&crossed, 1, IN | CONN_REPLY);
    let answers = conntrack::reverse(&crossed);
    table.restart.wrote(&answers, 1, CONN_OUTBOUND | 0x10);
    table.expect("answers of the refused connection", answers, None);
    let turned = table.client("answer came first", "203.0.113.9:40005", 8080, 3, 1);
    let answers = conntrack::reverse(&turned);
    table.restart.wrote(&answers, 1, CONN_OUTBOUND | 0x10);
    table.expect("answer taken for a new connection", answers, None);
    [fresh, live]
}

/// What the programs wrote between the attach and the policy for connections the kernel's table does not forward.
fn opened_meanwhile(table: &mut Table<'_>) -> ConnKey {
    let one = Some((1, 0));
    let cases = [
        (
            "refused",
            "203.0.113.9:40010",
            "198.51.100.1:5555",
            0x02,
            None,
        ),
        (
            "admitted",
            "203.0.113.9:40011",
            "198.51.100.1:8080",
            IN | 0x02,
            one,
        ),
        (
            "before the attach",
            "203.0.113.9:40012",
            "198.51.100.1:5555",
            IN | 0x10,
            one,
        ),
        (
            "host, refused",
            "198.51.100.1:40013",
            "203.0.113.9:25",
            CONN_OUTBOUND | 0x02,
            None,
        ),
        (
            "host, before the attach",
            "198.51.100.1:40016",
            "203.0.113.9:25",
            CONN_OUTBOUND | 0x10,
            None,
        ),
        (
            "host, admitted",
            "198.51.100.1:40014",
            "203.0.113.9:443",
            CONN_OUTBOUND | 0x02,
            one,
        ),
        (
            "answers of the host's",
            "203.0.113.9:443",
            "198.51.100.1:40014",
            CONN_REPLY | 0x12,
            one,
        ),
    ];
    for (what, from, to, flags, kept) in cases {
        let opened = key(from, to);
        table.restart.wrote(&opened, 1, flags);
        table.expect(what, opened, kept.map(|(state, _)| (state, flags)));
    }
    let late = key("203.0.113.9:443", "198.51.100.1:5558");
    table.restart.wrote(&late, 1, CONN_VERIFIED | 0x02);
    table.expect("refused, answers may leave", late, Some((1, 0)));
    let asked = key("203.0.113.9:443", "198.51.100.1:5559");
    table.restart.wrote(&asked, 0, 0x02);
    table.expect("asked for, answers may leave", asked, None);
    late
}

/// UDP flows from before the policy, and whether each stays.
fn udp_flows(restart: &Restart) -> Vec<(ConnKey, bool)> {
    restart.with(|maps| allow_port(maps, 5353, PROTO_UDP, INGRESS));
    let flows = [
        ("203.0.113.9:40015", "198.51.100.1:5555", false),
        // Egress is open to 443.
        ("203.0.113.9:443", "198.51.100.1:5555", false),
        ("203.0.113.9:40016", "198.51.100.1:5353", true),
    ];
    let flows = flows.map(|(from, to, stays)| {
        let flow = ConnKey {
            proto: PROTO_UDP,
            ..key(from, to)
        };
        let value = ConnVal {
            last_seen_ns: Now::read().ktime,
            ..ConnVal::default()
        };
        restart.with(|maps| {
            let table = maps.conntrack_in.as_mut().unwrap();
            table.insert(&flow, &value).unwrap();
        });
        (flow, stays)
    });
    flows.to_vec()
}

/// A port policy config that cannot be read.
struct Unreadable;

impl Map<u32, PortPolicyConfig> for Unreadable {
    fn get(&self, _: &u32) -> Result<Option<PortPolicyConfig>, MapError> {
        Err(MapError::Full)
    }

    fn insert(&mut self, _: &u32, _: &PortPolicyConfig) -> Result<(), MapError> {
        Err(MapError::Full)
    }

    fn insert_new(&mut self, _: &u32, _: &PortPolicyConfig) -> Result<bool, MapError> {
        Err(MapError::Full)
    }

    fn remove(&mut self, _: &u32) -> Result<bool, MapError> {
        Err(MapError::Full)
    }

    fn for_each(&self, _: &mut dyn FnMut(&u32, &PortPolicyConfig)) -> Result<(), MapError> {
        Err(MapError::Full)
    }

    fn capacity(&self) -> u32 {
        1
    }
}

/// The ways a take-over can fail, none of which takes a connection over.
fn failing_take_overs(restart: &Restart, probe: &ConnKey) {
    let deadline = || Instant::now() + TAKEOVER_LIMIT;
    let log = logged(|| {
        let no_table = Path::new("/nonexistent");
        restart
            .firewall
            .take_over_from(deadline(), no_table, Path::new(PROC));
    });
    assert_eq!(log, "", "without a table");
    let log = logged(|| restart.firewall.take_over_forwarded(Instant::now()));
    assert!(log.contains("took longer than"), "{log}");
    let mut sets = capabilities(None).unwrap();
    let all = sets.effective;
    sets.effective.remove(CapabilitySet::NET_ADMIN);
    set_capabilities(None, sets).unwrap();
    let log = logged(|| restart.firewall.take_over_forwarded(deadline()));
    let mut sets = capabilities(None).unwrap();
    sets.effective = all;
    set_capabilities(None, sets).unwrap();
    assert!(
        log.contains("WARN: ") && log.contains("Operation not permitted"),
        "{log}"
    );
    let readable =
        restart.with(|maps| std::mem::replace(&mut maps.port_policy_config, Box::new(Unreadable)));
    let log = logged(|| restart.firewall.take_over_forwarded(deadline()));
    restart.with(|maps| maps.port_policy_config = readable);
    let reported = log.matches("read the port policy config").count();
    assert_eq!(reported, 2, "the clean-up and the copy: {log}");
    assert_eq!(restart.entry(probe), None, "{log}");
}

/// After a restart the firewall holds the forwarded connections that its policy would let open, and no other.
#[test]
fn a_start_takes_over_what_the_policy_lets_open() {
    let Some(network) = Network::new() else {
        return;
    };
    let Some(mut restart) = Restart::new("wafio-take-over", network.wan) else {
        return;
    };
    restart.with(|maps| {
        switched_on(maps, false);
        let open = [(8080, INGRESS), (443, EGRESS)];
        ports(maps, [ACTION_DROP, ACTION_DROP], &open);
        allow_port(maps, 443, PROTO_UDP, EGRESS);
        block(maps, [203, 0, 113, 66]);
    });
    let mut table = Table {
        restart: &mut restart,
        wants: Vec::new(),
    };
    published_ports(&mut table);
    forwarded(&mut table);
    let [fresh, live] = written_meanwhile(&mut table);
    let late = opened_meanwhile(&mut table);
    let wants = table.wants;
    let flows = udp_flows(&restart);
    restart.repin();
    failing_take_overs(&restart, &wants[0].1);

    // Each start above left its own table.
    restart.repin();
    let download = ("203.0.113.9:443", "198.51.100.1:41000");
    assert!(!restart.passes(false, download.0, download.1, SYN_ACK));
    let log = logged(|| restart.take_over());
    for counted in [
        "took over 7 forwarded connections",
        "5 refused",
        "6 the firewall did not see open",
    ] {
        assert!(log.contains(counted), "{counted}: {log}");
    }
    assert!(!log.contains("WARN"), "{log}");
    for (what, key, want) in wants {
        let entry = restart.entry(&key);
        let entry = entry.map(|value| (value.tcp_state, value.flags_seen));
        assert_eq!(entry, want, "{what}: {key:?}");
    }
    for (flow, stays) in flows {
        let held = restart.with(|maps| maps.conntrack_in.as_ref().unwrap().get(&flow).unwrap());
        assert_eq!(held.is_some(), stays, "{flow:?}");
    }
    assert_eq!(restart.entry(&live).map(|value| value.packets), Some(7));
    let late_entry = restart.entry(&late).unwrap();
    assert!(late_entry.last_seen_ns == NEVER_FRESH && late_entry.first_seen_ns != 0);
    assert!(restart.entry(&fresh).is_some());
    // The programs honour what was written.
    assert!(restart.passes(false, download.0, download.1, SYN_ACK));
    assert!(!restart.passes(false, "203.0.113.9:40002", "198.51.100.1:5555", ACK));
    // The next start finds this table.
    let next = restart
        .firewall
        .earlier_connections()
        .ok()
        .flatten()
        .unwrap();
    assert!(
        next.get(&live)
            .unwrap()
            .is_some_and(|value| accepted(&value))
    );
    assert!(
        !next
            .get(&late)
            .unwrap()
            .is_some_and(|value| accepted(&value))
    );
}
