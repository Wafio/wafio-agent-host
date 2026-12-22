#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::sync::{Arc, Mutex};

use wafio_host_bpf::ProtectMaps;

use crate::{Background, ProcessRef, ProtectSettings, Protection, SelfCheck, StartError};

/// Clones share the set.
#[derive(Clone)]
pub struct ProtectedSet {
    inner: Arc<Inner>,
}

struct Inner {
    settings: ProtectSettings,
    maps: Mutex<ProtectMaps>,
    agent_pid: u32,
}

impl ProtectedSet {
    /// Fills the kernel set before it returns, then keeps it current on the tokio runtime of the caller.
    pub fn start(
        settings: ProtectSettings,
        maps: ProtectMaps,
        agent_pid: u32,
    ) -> Result<(Self, Background), StartError> {
        todo!()
    }

    /// Reads /proc anew, because the set may be seconds old.
    pub fn protects(&self, process: ProcessRef<'_>) -> Option<Protection> {
        todo!()
    }

    pub fn self_check(&self) -> SelfCheck {
        todo!()
    }

    /// Lets forked children of a protected process inherit its entry. Only when the exec and exit programs run:
    /// without them a child would keep the entry through any exec.
    pub fn allow_inheritance(&self) {
        todo!()
    }

    /// Processes in the kernel set.
    pub fn kernel_entries(&self) -> usize {
        todo!()
    }

    /// Children the kernel did not add since the object was loaded; the next scan adds them.
    pub fn refused_forks(&self) -> u64 {
        todo!()
    }

    pub fn has_kernel_set(&self) -> bool {
        todo!()
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<ProtectedSet>();
};
