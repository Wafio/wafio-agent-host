#![allow(
    unused_variables,
    dead_code,
    clippy::ptr_arg,
    reason = "stub: remove with the first real body"
)]

use std::sync::{Arc, Mutex};

use wafio_host_bpf::{EnforceMaps, LsmMaps};
use wafio_host_model::trace::{
    EnforcementEntry, EnforcementPolicy, KeepNames, PolicyHits, TraceEvent,
};
use wafio_host_protect::ProtectedSet;
use wafio_host_trace_rules::ChainStep;

use crate::{EnforceSettings, EnforceStatus, ReplaceError, ReplaceReport, Signals};

/// Clones share the policies and the log.
#[derive(Clone)]
pub struct Enforcer {
    inner: Arc<Inner>,
}

struct Inner {
    maps: Mutex<EnforceMaps>,
    lsm: Option<Mutex<LsmMaps>>,
    protect: ProtectedSet,
    signals: Arc<dyn Signals>,
    settings: EnforceSettings,
}

impl Enforcer {
    pub fn new(
        maps: EnforceMaps,
        lsm: Option<LsmMaps>,
        protect: ProtectedSet,
        signals: Arc<dyn Signals>,
        settings: EnforceSettings,
    ) -> Self {
        todo!()
    }

    /// Also writes the kernel's rules, the ring routes and the names it keeps. A refused list changes nothing.
    pub fn replace_policies(
        &self,
        policies: Vec<EnforcementPolicy>,
    ) -> Result<ReplaceReport, ReplaceError> {
        todo!()
    }

    pub fn policies(&self) -> Vec<EnforcementPolicy> {
        todo!()
    }

    pub fn policy_hits(&self) -> Vec<PolicyHits> {
        todo!()
    }

    pub fn keep_names(&self) -> Arc<KeepNames> {
        todo!()
    }

    /// Records what the kernel did, matches the policies and kills at once. Sets the action fields of the event.
    pub fn on_event(&self, event: &mut TraceEvent) {
        todo!()
    }

    /// Arms, disarms, and kills for a completed chain. A kill sets the action fields of the event.
    pub fn on_chain_steps(&self, steps: &[ChainStep], event: &mut TraceEvent) {
        todo!()
    }

    /// Drops every arm; for a new set of chains.
    pub fn clear_arms(&self) {
        todo!()
    }

    /// Whether the kernel can deny the last step of a chain.
    pub fn can_arm(&self) -> bool {
        todo!()
    }

    /// Collects the results of the kills left to the kernel, as updates of events that were stored before.
    pub fn take_outcomes(&self, out: &mut Vec<TraceEvent>) {
        todo!()
    }

    /// Rows to send, oldest first. A row waits a moment for the result of its kill.
    pub fn drain_log(&self, limit: usize, out: &mut Vec<EnforcementEntry>) {
        todo!()
    }

    pub fn log_pending(&self) -> bool {
        todo!()
    }

    /// Sends the waiting rows without a result; for the last batch before a stop.
    pub fn release_outcome_hold(&self) {
        todo!()
    }

    /// The newest rows, sent or not.
    pub fn recent_log(&self, limit: usize) -> Vec<EnforcementEntry> {
        todo!()
    }

    pub fn clear_log(&self) {
        todo!()
    }

    pub fn status(&self) -> EnforceStatus {
        todo!()
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Enforcer>();
};
