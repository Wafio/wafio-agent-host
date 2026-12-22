//! The maps of the BPF-LSM object.

use crate::{
    BoxMap, DroppedProgram, PerCpu,
    abi::{LsmArm, LsmCtl, LsmNameKey, LsmPathKey, LsmSlot},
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
