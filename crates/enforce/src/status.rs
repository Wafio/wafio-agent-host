use serde::Serialize;

/// Why BPF-LSM denies, or why not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LsmState {
    /// Kill policies also deny the operation.
    Active,
    /// The kernel does not run BPF-LSM programs.
    KernelLacksBpf,
    /// The list of active security modules could not be read.
    Unverified,
    /// Not asked for.
    #[default]
    Off,
    MissingObject,
    Failed,
}

/// The enforcement part of the trace status.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnforceStatus {
    pub policies: usize,
    /// Log rows dropped before they were sent.
    pub log_dropped: u64,
    /// How a kill of the agent reaches its process.
    pub termination_mode: &'static str,
    pub can_kill: bool,
    pub lsm: LsmState,
    /// The kill policies that deny on this host.
    pub lsm_policies: Vec<u32>,
    pub lsm_denied: u64,
    /// Denied because a kill was already on its way to the process.
    pub lsm_denied_killed: u64,
    /// Denied by the arm of a kill chain.
    pub lsm_denied_armed: u64,
    pub chain_kills: u64,
    pub chain_arms: u64,
}

/// What replacing the policies did, for the log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplaceReport {
    pub policies: usize,
    pub kernel_rules: usize,
    pub lsm_policies: usize,
    /// Stays empty: a kill without a narrowing match that nobody confirmed is refused here, and the policy bundle
    /// turns it into an alert before.
    pub kills_downgraded: Vec<u32>,
}
