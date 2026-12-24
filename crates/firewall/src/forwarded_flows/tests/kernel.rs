//! The take-over over the real netlink, maps and programs, in the lab VM: the links and connections it makes are those of
//! the VM.

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
    time::Instant,
};

use netlink_packet_route::address::{AddressAttribute, AddressFlags};
use rtnetlink::{Handle, LinkBridge, LinkDummy, RouteMessageBuilder};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, netlink, recv, send, socket_with,
};
use wafio_host_bpf::{
    FirewallMaps,
    abi::{ACTION_DROP, GlobalConfig, PortPolicyConfig, PortPolicyKey, PortPolicyVal},
};

use super::{super::*, ct_message, key};
use crate::{
    Firewall, link_stack,
    test_support::{attach, lab_programs, passes, settings},
};

/// Adds a TCP connection to the kernel's table, assured and established.
fn add_to_table(orig: [&str; 2], reply: [&str; 2]) {
    let mut payload = ct_message(orig, reply, PROTO_TCP, 3, 0x0e);
    // CTA_TIMEOUT, seconds.
    payload.extend(8_u16.to_ne_bytes());
    payload.extend(7_u16.to_ne_bytes());
    payload.extend(600_u32.to_be_bytes());
    let mut request = Vec::new();
    request.extend((16 + payload.len() as u32).to_ne_bytes());
    // IPCTNL_MSG_CT_NEW of the conntrack subsystem.
    request.extend((1_u16 << 8).to_ne_bytes());
    // NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE.
    request.extend(0x605_u16.to_ne_bytes());
    request.extend([0; 8]);
    request.extend(payload);
    let socket = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::NETFILTER),
    )
    .unwrap();
    send(&socket, &request, SendFlags::empty()).unwrap();
    let mut answer = [0; 256];
    let (read, _) = recv(&socket, &mut answer[..], RecvFlags::empty()).unwrap();
    let error = i32::from_ne_bytes(answer[16..20].try_into().unwrap());
    assert!(read >= 20 && error == 0, "add {orig:?}: {error}");
}

/// A bridge over `wan` with the addresses and default routes of the host, and a container network on `lan`.
struct Network {
    runtime: tokio::runtime::Runtime,
    handle: Handle,
    links: Vec<u32>,
}

impl Network {
    fn index(&self, name: &str) -> u32 {
        let links = self.runtime.block_on(link_stack::links(&self.handle));
        let link = links.unwrap().into_iter().find(|link| link.name == name);
        link.unwrap().index
    }

    fn address(&self, link: u32, address: &str, prefix: u8) {
        let address = address.parse().unwrap();
        let mut add = self.handle.address().add(link, address, prefix);
        add.message_mut()
            .attributes
            .push(AddressAttribute::Flags(AddressFlags::Nodad));
        self.runtime.block_on(add.execute()).unwrap();
    }

    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let entered = runtime.enter();
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        tokio::spawn(connection);
        drop(entered);
        let mut network = Self {
            runtime,
            handle,
            links: Vec::new(),
        };
        let add = |network: &Self, message| {
            let added = network.handle.link().add(message).execute();
            network.runtime.block_on(added).unwrap();
        };
        add(&network, LinkBridge::new("br").up().build());
        let bridge = network.index("br");
        add(
            &network,
            LinkDummy::new("wan").controller(bridge).up().build(),
        );
        add(&network, LinkDummy::new("lan").up().build());
        let lan = network.index("lan");
        network.links = vec![bridge, network.index("wan"), lan];
        network.address(bridge, "198.51.100.1", 24);
        network.address(bridge, "2001:db8::1", 64);
        network.address(lan, "172.17.0.1", 16);
        network.address(lan, "fd00::1", 64);
        let v4 = RouteMessageBuilder::<Ipv4Addr>::new()
            .output_interface(bridge)
            .gateway(Ipv4Addr::new(198, 51, 100, 254))
            .build();
        let v6 = RouteMessageBuilder::<Ipv6Addr>::new()
            .output_interface(bridge)
            .gateway("2001:db8::fe".parse().unwrap())
            .build();
        for route in [v4, v6] {
            let added = network.handle.route().add(route).execute();
            network.runtime.block_on(added).unwrap();
        }
        network
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        for &link in &self.links {
            let _ = self
                .runtime
                .block_on(self.handle.link().del(link).execute());
        }
    }
}

/// Deny in and out, but TCP 8080 in and 443 out.
fn restrict(maps: &mut FirewallMaps) {
    let config = GlobalConfig {
        enabled: 1,
        enable_conntrack: 1,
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
    for (port, direction) in [(8080, 0), (443, 1)] {
        let key = PortPolicyKey {
            port,
            proto: PROTO_TCP,
            direction,
        };
        maps.port_policy
            .insert(&key, &PortPolicyVal::default())
            .unwrap();
    }
}

fn verdict(firewall: &Firewall, outbound: bool, from: &str, to: &str) -> bool {
    let [from, to] = [from, to].map(|end| end.parse::<std::net::SocketAddr>().unwrap());
    let program = lock(&firewall.inner.program);
    let ends = ((from.ip(), from.port()), (to.ip(), to.port()));
    passes(
        program.as_ref().unwrap(),
        outbound,
        ends.0,
        ends.1,
        PROTO_TCP,
    )
}

/// A firewall over the programs of the lab, with the policy of [`restrict`].
fn started(pins: &Path, wan: u32) -> Option<Firewall> {
    let (program, mut maps) = lab_programs(pins)?;
    restrict(&mut maps);
    let firewall = Firewall::from_maps(maps, settings(), None);
    attach(&firewall, wan);
    *lock(&firewall.inner.program) = Some(program);
    Some(firewall)
}

#[test]
fn a_restart_keeps_the_forwarded_connections_the_policy_lets_open() {
    if std::env::var_os("WAFIO_TEST_BPF_DIR").is_none() {
        return;
    }
    let pins = Path::new("/sys/fs/bpf/wafio-take-over");
    let network = Network::new();
    let wan = network.links[1];
    let client = "203.0.113.9:40000";
    let refused_client = "203.0.113.9:40002";
    let published = key(client, "198.51.100.1:8080");
    let refused = key(refused_client, "198.51.100.1:5555");
    let download = key("198.51.100.1:41000", "203.0.113.9:443");
    let mail = key("198.51.100.1:41001", "203.0.113.9:25");
    let guest = key("[2001:db8:9::9]:40000", "[fd00::2]:8080");

    // The run before accepted these two, and leaves its table pinned.
    let before = started(pins, wan).unwrap();
    before
        .with_up(|up| {
            for accepted in [published, guest] {
                let value = ConnVal {
                    first_seen_ns: 1,
                    last_seen_ns: 1,
                    tcp_state: 1,
                    flags_seen: CONN_VERIFIED,
                    ..ConnVal::default()
                };
                up.dataplane
                    .maps
                    .conntrack
                    .insert(&accepted, &value)
                    .unwrap();
            }
        })
        .unwrap();
    before.pin_connections().unwrap();
    drop(before);

    add_to_table([client, "198.51.100.1:8080"], ["172.17.0.2:80", client]);
    add_to_table(
        [refused_client, "198.51.100.1:5555"],
        ["172.17.0.2:81", refused_client],
    );
    add_to_table(
        ["172.17.0.2:41000", "203.0.113.9:443"],
        ["203.0.113.9:443", "198.51.100.1:41000"],
    );
    add_to_table(
        ["172.17.0.2:41001", "203.0.113.9:25"],
        ["203.0.113.9:25", "198.51.100.1:41001"],
    );
    add_to_table(
        ["[2001:db8:9::9]:40000", "[fd00::2]:8080"],
        ["[fd00::2]:8080", "[2001:db8:9::9]:40000"],
    );

    let firewall = started(pins, wan).unwrap();
    let replies =
        |firewall: &Firewall| verdict(firewall, false, "203.0.113.9:443", "198.51.100.1:41000");
    assert!(!replies(&firewall), "nothing is taken over yet");
    firewall.take_over_forwarded(Instant::now() + Duration::from_secs(20));

    let held = |key: &ConnKey| {
        let value = firewall.with_up(|up| up.dataplane.maps.conntrack.get(key).unwrap());
        value.unwrap()
    };
    let inbound = CONN_VERIFIED | wafio_host_bpf::abi::CONN_HOST_ACKED;
    for taken in [published, guest] {
        assert_eq!(held(&taken).map(|value| value.flags_seen), Some(inbound));
    }
    assert_eq!(
        held(&download).map(|value| value.flags_seen),
        Some(CONN_OUTBOUND)
    );
    assert_eq!(
        held(&refused).map(|value| value.last_seen_ns),
        Some(NEVER_FRESH)
    );
    assert_eq!(held(&mail), None);
    assert!(replies(&firewall), "the answers of the download pass");
    assert!(!verdict(
        &firewall,
        false,
        refused_client,
        "198.51.100.1:5555"
    ));
    // The table of this run is what the next one finds.
    let next = firewall.earlier_connections().unwrap().unwrap();
    assert!(next.get(&published).unwrap().is_some());
}
