//! The maps of the BPF-LSM object.

use aya::Ebpf;

use crate::{
    BoxMap, DroppedProgram, MapError, PerCpu,
    abi::{LsmArm, LsmCtl, LsmNameKey, LsmPathKey, LsmSlot},
    map::{Objects, array, hash, lpm, per_cpu_array},
};

pub struct LsmMaps {
    pub ctl: BoxMap<u32, LsmCtl>,
    pub slots: BoxMap<u32, LsmSlot>,
    /// Lower-case process or file name to the slots that name it.
    pub names: BoxMap<LsmNameKey, u64>,
    pub paths: BoxMap<LsmPathKey, u64>,
    pub stats: BoxMap<u32, PerCpu<u64>>,
    pub arm_task: BoxMap<u32, LsmArm>,
    pub arm_cgroup: BoxMap<u64, LsmArm>,
    /// The latest expiry of any arm, at index 0.
    pub arm_until: BoxMap<u32, u64>,
    /// The hooks that run, such as `file_open`.
    pub hooks: Vec<String>,
    pub dropped: Vec<DroppedProgram>,
}

impl LsmMaps {
    /// `hooks` are those whose programs are attached.
    #[cfg_attr(not(test), expect(dead_code, reason = "the program types call it"))]
    pub(crate) fn take(
        lsm: &mut Ebpf,
        hooks: Vec<String>,
        dropped: Vec<DroppedProgram>,
    ) -> Result<Self, MapError> {
        let mut from = Objects(vec![lsm]);
        Ok(Self {
            ctl: from.required("wafio_lsm_ctl", array)?,
            slots: from.required("wafio_lsm_slots", array)?,
            names: from.required("wafio_lsm_names", hash)?,
            paths: from.required("wafio_lsm_paths", lpm)?,
            stats: from.required("wafio_lsm_stats", per_cpu_array)?,
            arm_task: from.required("wafio_lsm_arm_task", hash)?,
            arm_cgroup: from.required("wafio_lsm_arm_cgroup", hash)?,
            arm_until: from.required("wafio_lsm_arm_until", array)?,
            hooks,
            dropped,
        })
    }
}
