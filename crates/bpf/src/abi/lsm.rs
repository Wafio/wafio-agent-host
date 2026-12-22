//! Keys and values of the BPF-LSM object (`wafio_lsm.c`).

use super::c_structs;

pub const LSM_HOOKS: usize = 12;
/// `LsmArm::flags`: only connections to public addresses are denied.
pub const LSM_ARM_PUBLIC: u32 = 2;

/// Key of `wafio_lsm_names`, padded with zeros.
pub type LsmNameKey = [u8; 64];

c_structs! {
    struct LsmCtl: 128 {
        enabled: u32,
        agent_pid: u32,
        hook_mask: [u64; LSM_HOOKS],
        need_name: u64,
        need_path: u64,
        need_extra: u64,
    }

    struct LsmSlot: 32 {
        policy_id: u32,
        flags: u32,
        uid: u32,
        ip: [u8; 4],
        ports: [u16; 8],
    }

    /// Denial of the hooks in the mask for one process or cgroup, set by a kill chain.
    struct LsmArm: 32 {
        start_ticks: u64,
        expires_ns: u64,
        hooks: u64,
        flags: u32,
        pad: u32,
    }

    struct LsmPathKey: 260 {
        prefixlen: u32,
        data: [u8; 256],
    }
}
