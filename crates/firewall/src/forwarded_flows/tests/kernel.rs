//! The take-over over the real netlink, maps and programs, in the lab VM: the links and connections it makes are those of
//! the VM, so the tests run one after the other.

use std::{
    fs,
    net::SocketAddr,
    ops::ControlFlow,
    os::unix::fs::{PermissionsExt, chown, symlink},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Instant,
};

use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
use wafio_host_bpf::{
    BoxMap, FirewallMaps, FirewallProgram, Map, MapError,
    abi::{
        ACTION_ALLOW, ACTION_DROP, BlockVal, CONN_HOST_ACKED, CONN_REPLY, GEO_MODE_ALLOW,
        GeoConfig, GlobalConfig, PortPolicyConfig, PortPolicyKey, PortPolicyVal, Prefix4Key,
    },
};

use super::{super::*, key, with_maps};
use crate::{
    Firewall,
    clock::Now,
    flow_policy::accepted,
    test_support::{attach, lab_programs, passes, settings},
};

mod adopt;
mod host;

use host::{Network, add_to_table, established, flush_table, logged};

const IN: u32 = CONN_VERIFIED | CONN_HOST_ACKED;
const INGRESS: u8 = 0;
const EGRESS: u8 = 1;
/// SYN-ACK, PSH-ACK and ACK as the TCP header has them.
const SYN_ACK: u8 = 0x12;
const PUSH: u8 = 0x18;
const ACK: u8 = 0x10;

/// A firewall over the programs of the lab, and the table that the run before it left.
struct Restart {
    firewall: Firewall,
    before: FirewallProgram,
    earlier: BoxMap<ConnKey, ConnVal>,
}

impl Restart {
    /// `None` outside the lab VM. The firewall is attached to the interface `wan`.
    fn new(pins: &str, wan: u32) -> Option<Self> {
        let pins = Path::new("/sys/fs/bpf").join(pins);
        let (before, earlier) = lab_programs(&pins)?;
        let (program, maps) = lab_programs(&pins)?;
        let firewall = Firewall::from_maps(maps, settings(), None);
        attach(&firewall, wan);
        *lock(&firewall.inner.program) = Some(program);
        Some(Self {
            firewall,
            before,
            earlier: earlier.conntrack,
        })
    }

    /// Leaves the earlier table where the next take-over looks for it.
    fn repin(&self) {
        self.before.pin_connections().unwrap();
    }

    fn take_over(&self) {
        let deadline = Instant::now() + TAKEOVER_LIMIT;
        self.firewall.take_over_forwarded(deadline);
    }

    fn entry(&self, key: &ConnKey) -> Option<ConnVal> {
        with_maps(&self.firewall, |maps| maps.conntrack.get(key).unwrap())
    }

    /// An entry that the programs wrote, last used now.
    fn wrote(&self, key: &ConnKey, tcp_state: u32, flags_seen: u32) {
        let value = ConnVal {
            last_seen_ns: Now::read().ktime,
            tcp_state,
            flags_seen,
            ..ConnVal::default()
        };
        with_maps(&self.firewall, |maps| {
            maps.conntrack.insert(key, &value).unwrap();
        });
    }

    fn passes(&self, outbound: bool, from: &str, to: &str, flags: u8) -> bool {
        let [from, to] = [from, to].map(|end| end.parse::<SocketAddr>().unwrap());
        let program = lock(&self.firewall.inner.program);
        let (from, to) = ((from.ip(), from.port()), (to.ip(), to.port()));
        passes(
            program.as_ref().unwrap(),
            outbound,
            from,
            to,
            (PROTO_TCP, flags),
        )
    }

    fn with<T>(&self, work: impl FnOnce(&mut FirewallMaps) -> T) -> T {
        with_maps(&self.firewall, work)
    }
}

fn switched_on(maps: &mut FirewallMaps, geoblock: bool) {
    let config = GlobalConfig {
        enabled: 1,
        enable_conntrack: 1,
        enable_geoblock: u32::from(geoblock),
        ..GlobalConfig::default()
    };
    maps.config.insert(&0, &config).unwrap();
}

/// The port policy on with these defaults, and the listed TCP ports open.
fn ports(maps: &mut FirewallMaps, [ingress, egress]: [u32; 2], open: &[(u16, u8)]) {
    let config = PortPolicyConfig {
        enabled: 1,
        default_ingress: ingress,
        default_egress: egress,
        ..PortPolicyConfig::default()
    };
    maps.port_policy_config.insert(&0, &config).unwrap();
    for &(port, direction) in open {
        allow_port(maps, port, PROTO_TCP, direction);
    }
}

fn allow_port(maps: &mut FirewallMaps, port: u16, proto: u8, direction: u8) {
    let key = PortPolicyKey {
        port,
        proto,
        direction,
    };
    maps.port_policy
        .insert(&key, &PortPolicyVal::default())
        .unwrap();
}

fn block(maps: &mut FirewallMaps, address: [u8; 4]) {
    let value = BlockVal {
        prefixlen: 32,
        ..BlockVal::default()
    };
    let key = Prefix4Key {
        prefixlen: 32,
        addr: address,
    };
    let block = maps.block4.as_mut().unwrap();
    block.insert(&key, &value).unwrap();
}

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

/// A restart makes no accepted connection younger or more open than it was: the answers of one that is over still meet
/// the egress policy.
#[test]
fn a_take_over_makes_no_connection_younger_or_more_open() {
    let Some(network) = Network::new() else {
        return;
    };
    let Some(mut restart) = Restart::new("wafio-take-over-age", network.wan) else {
        return;
    };
    restart.with(|maps| {
        switched_on(maps, false);
        ports(maps, [ACTION_DROP, ACTION_DROP], &[(8080, INGRESS)]);
    });
    const SECOND: u64 = 1_000_000_000;
    let now = Now::read().ktime;
    // What, since its last packet, its state, its state in the kernel's table, the state taken over, whether its data
    // still passes.
    let cases = [
        (
            "quiet for an hour",
            (3600 * SECOND).min(now - 1),
            1,
            3,
            1,
            true,
        ),
        ("quiet for five days", 432_010 * SECOND, 1, 3, 1, false),
        ("closing", SECOND, 2, 5, 2, true),
        ("closing since the last packet", SECOND, 1, 5, 2, true),
        ("closed", 310 * SECOND, 2, 3, 2, false),
        (
            "closed, open in the table until now",
            310 * SECOND,
            1,
            5,
            2,
            false,
        ),
        ("reset", 310 * SECOND, 3, 5, 3, false),
    ];
    for (port, (what, ago, state, table_state, want, goes_on)) in (40000..).zip(cases) {
        let client = format!("203.0.113.9:{port}");
        let entry = key(&client, "198.51.100.1:8080");
        // Before the boot the difference wraps to a time that is not fresh either.
        let was = ConnVal {
            last_seen_ns: now.wrapping_sub(ago),
            tcp_state: state,
            flags_seen: CONN_VERIFIED | 0x12,
            ..ConnVal::default()
        };
        restart.earlier.insert(&entry, &was).unwrap();
        let orig = [client.as_str(), "198.51.100.1:8080"];
        add_to_table(orig, ["172.17.0.2:80", &client], table_state);
        restart.repin();
        restart.take_over();
        let taken = restart.entry(&entry);
        let taken = taken.map(|value| (value.last_seen_ns, value.tcp_state));
        assert_eq!(taken, Some((was.last_seen_ns, want)), "{what}");
        let data = restart.passes(true, "198.51.100.1:8080", &client, PUSH);
        assert_eq!(data, goes_on, "{what}: the host's data passes");
    }
}

/// While the agent runs, geo allow mode spares the connections that the firewall accepted before the mode was set, of the
/// host and of containers. Everything else in the policy counts for them too.
#[test]
fn geo_allow_mode_spares_what_a_running_agent_accepted_before_it() {
    let Some(network) = Network::new() else {
        return;
    };
    let Some(restart) = Restart::new("wafio-take-over-geo", network.wan) else {
        return;
    };
    let since = Now::read().ktime;
    restart.with(|maps| {
        switched_on(maps, true);
        ports(maps, [ACTION_DROP, ACTION_DROP], &[(8080, INGRESS)]);
        block(maps, [203, 0, 113, 66]);
        let geo = GeoConfig {
            mode: GEO_MODE_ALLOW,
            allow_since_ns: since,
            ..GeoConfig::default()
        };
        maps.geo_config.as_mut().unwrap().insert(&0, &geo).unwrap();
    });
    restart.repin();
    let accepted = CONN_VERIFIED | 0x12;
    let connections = [
        (
            "accepted before allow mode",
            "203.0.113.9:40000",
            8080,
            since - 1,
            accepted,
            true,
        ),
        (
            "accepted after it",
            "203.0.113.9:40001",
            8080,
            since + 1,
            accepted,
            false,
        ),
        (
            "not accepted",
            "203.0.113.9:40002",
            8080,
            since - 1,
            0x12,
            false,
        ),
        (
            "on a refused port",
            "203.0.113.9:40003",
            5555,
            since - 1,
            accepted,
            false,
        ),
        (
            "from a blocked address",
            "203.0.113.66:40004",
            8080,
            since - 1,
            accepted,
            false,
        ),
    ];
    // The host's own address, and one the host forwards.
    let hosts = ["198.51.100.1", "198.51.100.2"];
    for running in [false, true] {
        for (host, forwarded) in hosts.into_iter().zip([false, true]) {
            for (_, client, port, first_seen_ns, flags_seen, _) in connections {
                let to = format!("{host}:{port}");
                if forwarded && !running {
                    add_to_table([client, &to], ["172.17.0.2:80", client], 3);
                }
                let value = ConnVal {
                    first_seen_ns,
                    last_seen_ns: Now::read().ktime,
                    packets: 7,
                    tcp_state: 1,
                    flags_seen,
                    ..ConnVal::default()
                };
                restart.with(|maps| {
                    maps.conntrack.insert(&key(client, &to), &value).unwrap();
                });
            }
        }
        restart.take_over();
        for host in hosts {
            for (what, client, port, _, _, goes_on) in connections {
                let entry = restart.entry(&key(client, &format!("{host}:{port}")));
                let stays = entry.is_some_and(|value| value.packets == 7);
                assert_eq!(
                    stays,
                    running && goes_on,
                    "to {host}, {what}, running {running}"
                );
            }
        }
    }
}

/// What the firewall recorded about a connection of the host holds after a start: one that the host opened meets the
/// egress policy, one that it accepted goes on.
#[test]
fn a_start_keeps_who_opened_the_connections_of_the_host() {
    for (v6, opened) in [(false, false), (false, true), (true, false), (true, true)] {
        let loopback = established(v6);
        let pins = format!("wafio-take-over-host-{v6}-{opened}");
        let Some(mut restart) = Restart::new(&pins, 1) else {
            return;
        };
        flush_table();
        let server = SocketAddr::new(loopback.host, loopback.server_port).to_string();
        let client = SocketAddr::new(loopback.host, loopback.client_port).to_string();
        // What the server sends.
        let out = key(&server, &client);
        let (record, flags_seen) = if opened {
            (out, CONN_OUTBOUND | 0x12)
        } else {
            (conntrack::reverse(&out), CONN_VERIFIED | 0x12)
        };
        let value = ConnVal {
            tcp_state: 1,
            flags_seen,
            ..ConnVal::default()
        };
        restart.earlier.insert(&record, &value).unwrap();
        restart.repin();
        restart.with(|maps| switched_on(maps, false));
        let data = |restart: &Restart| restart.passes(true, &server, &client, PUSH);
        assert!(data(&restart), "without a policy");
        let log = logged(|| {
            let egress = |restart: &mut Restart, default: u32, passes: bool| {
                restart.with(|maps| ports(maps, [ACTION_ALLOW, default], &[]));
                let deadline = Instant::now() + TAKEOVER_LIMIT;
                let no_table = Path::new("/nonexistent");
                restart
                    .firewall
                    .take_over_from(deadline, no_table, Path::new(PROC));
                assert_eq!(data(restart), passes, "v6 {v6}, opened {opened}");
            };
            egress(&mut restart, ACTION_DROP, !opened);
            let refused = restart.entry(&out);
            assert_eq!(
                refused.is_some_and(|value| value.last_seen_ns == NEVER_FRESH),
                opened
            );
            let accepted = restart.entry(&conntrack::reverse(&out));
            assert_eq!(accepted.is_none(), opened, "{accepted:?}");
            egress(&mut restart, ACTION_ALLOW, true);
            egress(&mut restart, ACTION_ALLOW, true);
            let used = restart.entry(&out);
            assert_eq!(used.is_some_and(|value| value.packets == 2), opened);
            // The agent goes on with its own table.
            egress(&mut restart, ACTION_DROP, !opened);
        });
        assert_eq!(log, "");
    }
}

/// Only a table that the agent itself left counts as the earlier connections. Any other is reported, and the next start
/// has one again.
#[test]
fn only_a_table_the_agent_left_counts_as_the_earlier_connections() {
    let Some(restart) = Restart::new("wafio-take-over-pins", 1) else {
        return;
    };
    flush_table();
    let pins = Path::new("/sys/fs/bpf/wafio-take-over-pins");
    let path = pins.join("wafio_conntrack");
    let moved = pins.join("moved");
    let left = || restart.repin();
    let not_private = "is not private to the agent";
    let cases: [(&str, &dyn Fn(), &str, bool); 6] = [
        ("left by an agent", &left, "", true),
        ("none", &|| fs::remove_file(&path).unwrap(), "", true),
        (
            "of another user",
            &|| {
                left();
                chown(&path, Some(65534), Some(65534)).unwrap();
            },
            not_private,
            true,
        ),
        (
            "writable by others",
            &|| {
                left();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
            },
            not_private,
            true,
        ),
        (
            "a link",
            &|| {
                left();
                fs::rename(&path, &moved).unwrap();
                symlink(&moved, &path).unwrap();
            },
            not_private,
            true,
        ),
        (
            "in a directory of another user",
            &|| {
                left();
                chown(pins, Some(65534), Some(65534)).unwrap();
            },
            not_private,
            false,
        ),
    ];
    for (what, plant, reason, heals) in cases {
        plant();
        let log = logged(|| restart.take_over());
        if reason.is_empty() {
            assert_eq!(log, "", "{what}");
        } else {
            assert!(log.contains(reason), "{what}: {log}");
        }
        let next = restart.firewall.earlier_connections();
        assert_eq!(matches!(next, Ok(Some(_))), heals, "{what}");
    }
    chown(pins, Some(0), Some(0)).unwrap();
}

/// A policy pushed while the copy runs decides about the rest of the table.
#[test]
fn a_policy_pushed_during_the_copy_decides_the_rest() {
    const ALL: usize = 5000;
    let Some(network) = Network::new() else {
        return;
    };
    let Some(mut restart) = Restart::new("wafio-take-over-push", network.wan) else {
        return;
    };
    restart.with(|maps| {
        switched_on(maps, false);
        ports(maps, [ACTION_ALLOW, ACTION_DROP], &[]);
    });
    for i in 0..ALL {
        let [high, low] = u16::try_from(i).unwrap().to_be_bytes();
        let client = format!("203.0.{high}.{low}:40000");
        add_to_table(
            [&client, "198.51.100.1:8080"],
            ["172.17.0.2:80", &client],
            3,
        );
        let value = ConnVal {
            tcp_state: 1,
            flags_seen: CONN_VERIFIED,
            ..ConnVal::default()
        };
        let entry = key(&client, "198.51.100.1:8080");
        restart.earlier.insert(&entry, &value).unwrap();
    }
    restart.repin();
    let done = AtomicBool::new(false);
    let firewall = &restart.firewall;
    let push = || {
        with_maps(firewall, |maps| {
            let mut any = false;
            let walked = maps.conntrack.walk_until(&mut |_, _| {
                any = true;
                ControlFlow::Break(())
            });
            walked.unwrap();
            any.then(|| {
                ports(maps, [ACTION_DROP, ACTION_DROP], &[]);
                let mut held = 0;
                maps.conntrack.for_each(&mut |_, _| held += 1).unwrap();
                held
            })
        })
    };
    let (log, held) = thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            while !done.load(Ordering::Acquire) {
                if let Some(held) = push() {
                    return Some(held);
                }
                thread::yield_now();
            }
            None
        });
        let log = logged(|| restart.take_over());
        done.store(true, Ordering::Release);
        (log, watcher.join().unwrap())
    });
    let held: usize = held.expect("the copy ended before it wrote");
    assert!(held < ALL, "all entries were written before the push");
    let counted = [
        format!("took over {held} forwarded connections"),
        format!("{} refused", ALL - held),
    ];
    for counted in counted {
        assert!(log.contains(&counted), "{counted}: {log}");
    }
}
