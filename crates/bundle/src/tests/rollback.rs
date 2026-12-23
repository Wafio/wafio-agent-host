use std::sync::Arc;

use wafio_host_model::Refusal;

use super::{
    agent,
    fake::{Call, Host},
    paths,
};
use crate::{Bundles, PolicyOrigin, TargetError};

const BEFORE: &[u8] = br#"{"trace_policies":[{"id":1,"name":"before","action":"alert","match_comm":"nc"}],
    "ebpf_state":{"blocklist":[{"ip":"192.0.2.1"}],"trace_config":{"enabled":true,"event_types":["execve"]}}}"#;
const AFTER: &[u8] = br#"{"trace_policies":[{"id":2,"name":"after","action":"alert","match_comm":"sh"}],
    "ebpf_state":{"blocklist":[{"ip":"192.0.2.2"}],"trace_config":{"enabled":true,"event_types":["openat"]}}}"#;

/// A host that runs `BEFORE`, with its log of calls cleared.
struct Running {
    dir: tempfile::TempDir,
    host: Arc<Host>,
    bundles: Bundles,
}

impl Running {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(Host::new());
        let bundles = agent(&host, dir.path());
        bundles.apply(1, BEFORE).unwrap();
        host.world().calls.clear();
        Self { dir, host, bundles }
    }

    /// Applies `AFTER`, which must fail, and checks that all three owners and the record are as before.
    fn fails(&self) -> Refusal {
        let owners = || {
            let world = self.host.world();
            let parts = (world.in_force.clone(), world.config.clone());
            (parts, world.policies.clone())
        };
        let record = || std::fs::read(paths(self.dir.path()).state).unwrap();
        let (owned, saved) = (owners(), record());
        let refusal = self.bundles.apply(2, AFTER).unwrap_err();
        assert_eq!(owners(), owned);
        assert_eq!(record(), saved);
        assert_eq!(self.bundles.policy_source().generation, "1");
        refusal
    }

    fn calls(&self) -> Vec<Call> {
        self.host.world().calls.clone()
    }
}

#[test]
fn a_firewall_write_that_fails_puts_the_firewall_back() {
    let running = Running::new();
    running
        .host
        .fail(Call::Apply, TargetError::Failed("map full".into()));
    assert_eq!(running.fails(), Refusal::RolledBack("map full".into()));
    assert_eq!(
        running.calls(),
        [Call::Snapshot, Call::Apply, Call::Restore]
    );
}

#[test]
fn a_trace_config_that_fails_puts_the_firewall_and_the_config_back() {
    let running = Running::new();
    running
        .host
        .fail(Call::SetConfig, TargetError::Failed("no map".into()));
    assert_eq!(running.fails(), Refusal::RolledBack("no map".into()));
    let want = [
        Call::Snapshot,
        Call::Apply,
        Call::SetConfig,
        Call::Restore,
        Call::SetConfig,
    ];
    assert_eq!(running.calls(), want);
}

#[test]
fn a_policy_write_that_fails_puts_all_three_back() {
    let running = Running::new();
    running
        .host
        .fail(Call::Replace, TargetError::Failed("no slot".into()));
    assert_eq!(running.fails(), Refusal::RolledBack("no slot".into()));
    let want = [
        Call::Snapshot,
        Call::Apply,
        Call::SetConfig,
        Call::Replace,
        Call::Restore,
        Call::SetConfig,
        Call::Replace,
    ];
    assert_eq!(running.calls(), want);
}

#[test]
fn a_tracer_that_does_not_run_leaves_the_firewall_as_it_was() {
    let running = Running::new();
    running.host.world().tracing = false;
    let refusal = running.fails();
    assert_eq!(
        refusal,
        Refusal::Bundle("runtime tracing unavailable".into())
    );
    // Known before the first write: the firewall is not written and put back.
    assert_eq!(running.calls(), []);
}

#[test]
fn a_part_that_refuses_is_not_written_back() {
    let running = Running::new();
    let refused = TargetError::Refused {
        code: None,
        reason: "duplicate".into(),
    };
    running.host.fail(Call::Replace, refused);
    assert_eq!(running.fails(), Refusal::RolledBack("duplicate".into()));
    assert_eq!(running.calls().last(), Some(&Call::SetConfig));
}

#[test]
fn a_rollback_that_fails_is_reported_as_a_degraded_state() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Host::new());
    host.fail(Call::Replace, TargetError::Failed("no slot".into()));
    host.fail(Call::Restore, TargetError::Failed("lost".into()));
    let bundles = agent(&host, dir.path());
    let refusal = bundles.apply(1, AFTER).unwrap_err();
    assert_eq!(
        refusal.to_string(),
        "apply failed: no slot; rollback failed, state degraded: lost"
    );
    // The other two parts are still put back.
    assert_eq!(host.world().calls.last(), Some(&Call::Replace));
    assert!(host.world().policies.is_empty());
    assert_eq!(bundles.policy_source().source, PolicyOrigin::Default);
    assert!(!paths(dir.path()).state.exists());
}

#[test]
fn nothing_is_written_without_a_snapshot_to_go_back_to() {
    let running = Running::new();
    running
        .host
        .fail(Call::Snapshot, TargetError::Failed("read failed".into()));
    assert_eq!(running.fails(), Refusal::Bundle("read failed".into()));
    assert_eq!(running.calls(), [Call::Snapshot]);
}
