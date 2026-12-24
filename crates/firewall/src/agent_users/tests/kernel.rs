//! The pass to the control plane against the program, in the lab VM.

use std::{net::SocketAddr, path::Path};

use wafio_host_bpf::abi::{
    ACTION_DROP, Be16, CONTROL_PLANE_AGENTS_ONLY, CpEndpointKey, GlobalConfig, IpKey,
    PortPolicyConfig,
};

use crate::test_support::{lab_programs, passes};

/// The host's root keeps the pass to the control plane when it is for the agents only, and a packet that opens no
/// connection needs no user.
#[test]
fn root_reaches_the_control_plane_in_every_egress_mode() {
    let pins = Path::new("/sys/fs/bpf/wafio-agent-users");
    let Some((program, mut maps)) = lab_programs(pins) else {
        return;
    };
    let config = GlobalConfig {
        enabled: 1,
        ..GlobalConfig::default()
    };
    maps.config.insert(&0, &config).unwrap();
    let [local, remote] = ["192.0.2.10", "198.51.100.10"].map(|ip| ip.parse().unwrap());
    let endpoint = CpEndpointKey {
        ip: IpKey::from(remote),
        port: Be16::from(9090),
        proto: 6,
        ..CpEndpointKey::default()
    };
    let pinned = maps.cp_endpoints.as_mut().unwrap();
    pinned.insert(&endpoint, &1).unwrap();
    let out = |from: u16, to: SocketAddr, flags: u8| {
        passes(
            &program,
            true,
            (local, from),
            (to.ip(), to.port()),
            (6, flags),
        )
    };
    for mode in [0, CONTROL_PLANE_AGENTS_ONLY, 2] {
        let ports = PortPolicyConfig {
            enabled: 1,
            default_egress: ACTION_DROP,
            other_protocols: mode << 16,
            ..PortPolicyConfig::default()
        };
        maps.port_policy_config.insert(&0, &ports).unwrap();
        for flags in [0x02, 0x10, 0x18, 0x11, 0x04] {
            let to = SocketAddr::new(remote, 9090);
            assert!(out(41000, to, flags), "mode {mode}, flags {flags:#x}");
        }
        let other = SocketAddr::new(remote, 9091);
        assert!(!out(41001, other, 0x02), "mode {mode}, another port");
    }
}
