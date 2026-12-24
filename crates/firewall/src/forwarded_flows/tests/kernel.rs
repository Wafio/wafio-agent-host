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

use wafio_host_bpf::{
    BoxMap, FirewallMaps, FirewallProgram,
    abi::{
        ACTION_ALLOW, ACTION_DROP, BlockVal, CONN_HOST_ACKED, GEO_MODE_ALLOW, GeoConfig,
        GlobalConfig, PortPolicyConfig, PortPolicyKey, PortPolicyVal, Prefix4Key,
    },
};

use super::{super::*, key, with_maps};
use crate::{
    Firewall,
    clock::Now,
    test_support::{attach, lab_programs, passes, settings},
};

mod adopt;
mod host;
mod table;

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
    let connections = connections_around(since);
    // The host's own address, and one the host forwards.
    let hosts = ["198.51.100.1", "198.51.100.2"];
    for running in [false, true] {
        for (host, forwarded) in hosts.into_iter().zip([false, true]) {
            for (_, client, port, value, _) in &connections {
                let to = format!("{host}:{port}");
                if forwarded && !running {
                    add_to_table([client, &to], ["172.17.0.2:80", client], 3);
                }
                let value = ConnVal {
                    last_seen_ns: Now::read().ktime,
                    ..*value
                };
                restart.with(|maps| {
                    maps.conntrack.insert(&key(client, &to), &value).unwrap();
                });
            }
        }
        restart.take_over();
        for host in hosts {
            for (what, client, port, _, goes_on) in connections {
                let entry = restart.entry(&key(client, &format!("{host}:{port}")));
                let stays = entry.is_some_and(|value| value.packets == 7);
                let want = running && goes_on;
                assert_eq!(stays, want, "to {host}, {what}, running {running}");
            }
        }
    }
}

/// Clients that connected around the switch to allow mode at `since`, and whether each goes on while the agent runs.
fn connections_around(since: u64) -> [(&'static str, &'static str, u16, ConnVal, bool); 5] {
    let accepted = CONN_VERIFIED | 0x12;
    let (before, after) = (since - 1, since + 1);
    [
        (
            "accepted before allow mode",
            "203.0.113.9:40000",
            8080,
            before,
            accepted,
            true,
        ),
        (
            "accepted after it",
            "203.0.113.9:40001",
            8080,
            after,
            accepted,
            false,
        ),
        (
            "not accepted",
            "203.0.113.9:40002",
            8080,
            before,
            0x12,
            false,
        ),
        (
            "on a refused port",
            "203.0.113.9:40003",
            5555,
            before,
            accepted,
            false,
        ),
        (
            "from a blocked address",
            "203.0.113.66:40004",
            8080,
            before,
            accepted,
            false,
        ),
    ]
    .map(|(what, client, port, first_seen_ns, flags_seen, goes_on)| {
        let value = ConnVal {
            first_seen_ns,
            packets: 7,
            tcp_state: 1,
            flags_seen,
            ..ConnVal::default()
        };
        (what, client, port, value, goes_on)
    })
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
