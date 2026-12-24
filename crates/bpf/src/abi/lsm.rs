//! Keys and values of the BPF-LSM object (`wafio_lsm.c`).

use super::c_structs;

pub const LSM_HOOKS: usize = 12;
/// Policies the object can hold: one bit of a mask for each.
pub const LSM_SLOTS: usize = 64;

/// Index of a hook in `LsmCtl::hook_mask`, and its bit in `LsmArm::hooks`.
pub const LSM_HOOK_EXEC: u32 = 0;
pub const LSM_HOOK_OPEN: u32 = 1;
pub const LSM_HOOK_CONNECT: u32 = 2;
pub const LSM_HOOK_SEND: u32 = 3;
pub const LSM_HOOK_MODULE_FILE: u32 = 4;
pub const LSM_HOOK_MODULE_DATA: u32 = 5;
pub const LSM_HOOK_BPF: u32 = 6;
pub const LSM_HOOK_UNLINK: u32 = 7;
pub const LSM_HOOK_RENAME: u32 = 8;
pub const LSM_HOOK_CHMOD: u32 = 9;
pub const LSM_HOOK_CHOWN: u32 = 10;
pub const LSM_HOOK_SOCKET: u32 = 11;

/// `LsmSlot::flags`: the fields of the slot that must match.
pub const LSM_NEED_UID: u32 = 1;
pub const LSM_NEED_IP: u32 = 2;
pub const LSM_NEED_PORT: u32 = 4;
/// The policy has full coverage.
pub const LSM_FULL: u32 = 8;

/// Why an operation was denied: a policy, a kill on its way, an arm.
pub const LSM_STAT_POLICY: u32 = 0;
pub const LSM_STAT_PENDING: u32 = 1;
pub const LSM_STAT_ARMED: u32 = 2;
/// Not denied: a condition of a policy could not be checked.
pub const LSM_STAT_UNSURE: u32 = 3;

/// Bits of `LsmArm::flags`.
pub const LSM_ARM_ON: u32 = 1;
/// Only connections to public addresses are denied.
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
