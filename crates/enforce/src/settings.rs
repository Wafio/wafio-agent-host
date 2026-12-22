use crate::LsmState;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnforceSettings {
    pub agent_pid: u32,
    /// What became of the BPF-LSM object; `Active` needs its maps.
    pub lsm: LsmState,
    /// The ring of kill candidates has a reader, so the kernel may use it.
    pub priority_ring: bool,
}
