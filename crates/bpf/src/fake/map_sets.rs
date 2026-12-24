//! Complete map sets, with the sizes the objects declare.
//!
//! A test that reads or fills a map puts its own [`FakeMap`] into the field and keeps a clone.

use super::FakeMap;
use crate::{
    EnforceMaps, FirewallMaps, LsmMaps, ProtectMaps, RuntimeMaps, TraceMaps,
    abi::{LSM_SLOTS, MAX_CP_ENDPOINTS},
};

/// One slot for each event type.
const EVENT_TYPES: u32 = 32;

const LSM_HOOK_NAMES: [&str; 15] = [
    "bprm_check_security",
    "file_open",
    "socket_connect",
    "socket_sendmsg",
    "kernel_read_file",
    "kernel_load_data",
    "bpf",
    "path_mknod",
    "path_truncate",
    "path_unlink",
    "path_rmdir",
    "path_rename",
    "path_chmod",
    "path_chown",
    "socket_create",
];

pub fn firewall_maps() -> FirewallMaps {
    FirewallMaps {
        config: FakeMap::array(1).boxed(),
        allow4: Some(FakeMap::new(10_000).boxed()),
        allow6: Some(FakeMap::new(10_000).boxed()),
        block4: Some(FakeMap::new(100_000).boxed()),
        block6: Some(FakeMap::new(100_000).boxed()),
        jail: FakeMap::new(65_536).boxed(),
        rate_config: FakeMap::array(1).boxed(),
        rate_state: FakeMap::new(100_000).boxed(),
        syn_state: FakeMap::new(200_000).boxed(),
        conntrack: FakeMap::new(500_000).boxed(),
        conntrack_in: Some(FakeMap::new(100_000).boxed()),
        port_scan: FakeMap::new(100_000).boxed(),
        port_scan_config: FakeMap::array(1).boxed(),
        anomaly_config: FakeMap::array(1).boxed(),
        geoip: FakeMap::new(100_000).boxed(),
        geo_blocked: FakeMap::new(512).boxed(),
        geo_config: Some(FakeMap::array(1).boxed()),
        geo_cidr4: FakeMap::new(262_144).boxed(),
        geo_cidr6: FakeMap::new(262_144).boxed(),
        geo_local4: Some(FakeMap::new(1024).boxed()),
        geo_local6: Some(FakeMap::new(1024).boxed()),
        port_policy: FakeMap::new(4096).boxed(),
        port_policy_config: FakeMap::array(1).boxed(),
        egress_blocklist: FakeMap::new(100_000).boxed(),
        egress_subnet4: Some(FakeMap::new(16_384).boxed()),
        egress_subnet6: Some(FakeMap::new(8192).boxed()),
        cp_endpoints: Some(FakeMap::new(MAX_CP_ENDPOINTS as u32).boxed()),
        agent_uids: Some(FakeMap::new(16).boxed()),
        bandwidth: FakeMap::new(100_000).boxed(),
        metrics: FakeMap::array(1).boxed(),
        state_full: Some(FakeMap::array(3).boxed()),
    }
}

pub fn trace_maps() -> TraceMaps {
    TraceMaps {
        protect: ProtectMaps {
            tgids: Some(FakeMap::new(1024).boxed()),
            images: Some(FakeMap::new(1024).boxed()),
            fork_budget: Some(FakeMap::array(3).boxed()),
        },
        enforce: EnforceMaps {
            rules: FakeMap::new(64).boxed(),
            deferred: Some(FakeMap::new(4096).boxed()),
            priority_rules: Some(FakeMap::array(EVENT_TYPES).boxed()),
            priority_ctl: Some(FakeMap::array(1).boxed()),
            priority_names: Some(FakeMap::new(256).boxed()),
            keep_names: Some(FakeMap::new(1024).boxed()),
        },
        runtime: RuntimeMaps {
            config: FakeMap::array(1).boxed(),
            dropped: FakeMap::array(EVENT_TYPES).boxed(),
            shed: Some(FakeMap::array(EVENT_TYPES).boxed()),
            priority_stats: Some(FakeMap::array(4).boxed()),
            open_ctl: Some(FakeMap::array(1).boxed()),
            open_stats: Some(FakeMap::array(5).boxed()),
            open_pending: Some(FakeMap::new(2048).boxed()),
        },
    }
}

/// Every hook runs.
pub fn lsm_maps() -> LsmMaps {
    LsmMaps {
        ctl: FakeMap::array(1).boxed(),
        slots: FakeMap::array(LSM_SLOTS as u32).boxed(),
        names: FakeMap::new(1024).boxed(),
        paths: FakeMap::new(1024).boxed(),
        stats: FakeMap::array(4).boxed(),
        arm_task: FakeMap::new(4096).boxed(),
        arm_cgroup: FakeMap::new(1024).boxed(),
        arm_until: FakeMap::array(1).boxed(),
        hooks: LSM_HOOK_NAMES.map(String::from).to_vec(),
        dropped: Vec::new(),
    }
}
