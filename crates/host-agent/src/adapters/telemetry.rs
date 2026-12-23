//! Fills the telemetry batches from the running parts.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::value::{RawValue, to_raw_value};
use wafio_host_control::{BatchCounts, FastBatch, SlowBatch, TelemetrySource, TraceRecord};
use wafio_host_firewall::{Firewall, FirewallStatus};

use super::{Reports, Tracing};

/// Rows of one snapshot, and the events that make a batch full.
const ROWS: usize = 500;

impl TelemetrySource for Reports {
    fn fill_fast(&self, batch: &mut FastBatch, limit: usize, metrics: bool) {
        if let Some(firewall) = &self.parts.firewall {
            if metrics {
                // This runs on an async worker, so it must not wait for the dataplane.
                batch.metrics = firewall.last_metrics();
            }
            firewall.drain_events(limit, &mut batch.firewall_events);
        }
        if let Some(Tracing { runtime, enforcer }) = &self.parts.tracing {
            let mut queued = Vec::new();
            runtime.drain(limit, &mut queued);
            let records = queued.into_iter().map(|queued| TraceRecord {
                event: queued.event,
                class: queued.class,
                container: queued.container,
            });
            batch.trace_events.extend(records);
            batch.forward = Some(runtime.take_forward_report());
            enforcer.drain_log(limit, &mut batch.enforcement);
        }
    }

    fn fill_slow(&self, batch: &mut SlowBatch, snapshots: bool) {
        batch.host_info = json(&self.host());
        batch.firewall_status = self.firewall_status().as_ref().and_then(json);
        if let Some(firewall) = &self.parts.firewall {
            if snapshots {
                batch.connections = firewall.connections(ROWS).ok().as_ref().and_then(json);
                batch.bandwidth = firewall.bandwidth(ROWS).ok().as_ref().and_then(json);
            }
            add_rule_hits(&mut batch.rule_stats, firewall);
        }
        if let Some(Tracing { runtime, enforcer }) = &self.parts.tracing {
            batch.trace_status = json(&runtime.status());
            batch.trace_stats = json(&runtime.stats());
            let hits = json(&enforcer.policy_hits());
            batch
                .rule_stats
                .extend(hits.map(|hits| ("trace_policies", hits)));
        }
    }

    fn urgent(&self) -> bool {
        let tracing = self.parts.tracing.as_ref();
        tracing.is_some_and(|tracing| tracing.runtime.urgent() || tracing.enforcer.log_pending())
    }

    fn full_batch_waiting(&self) -> bool {
        let firewall = self.parts.firewall.as_ref();
        let tracing = self.parts.tracing.as_ref();
        firewall.is_some_and(|firewall| firewall.pending_events() >= ROWS)
            || tracing.is_some_and(|tracing| tracing.runtime.queued() >= ROWS)
    }

    fn note_lost(&self, counts: &BatchCounts) {
        if let Some(tracing) = &self.parts.tracing {
            tracing.runtime.note_delivery_loss(counts.trace);
        }
    }

    fn release_outcome_hold(&self) {
        if let Some(tracing) = &self.parts.tracing {
            tracing.enforcer.release_outcome_hold();
        }
    }
}

impl Reports {
    /// `None` when no firewall was asked for. One that did not start says why.
    fn firewall_status(&self) -> Option<FirewallStatus> {
        if let Some(firewall) = &self.parts.firewall {
            return Some(firewall.status());
        }
        let failure = self.parts.firewall_failure.clone()?;
        Some(FirewallStatus {
            coverage_warnings: vec![failure],
            ..FirewallStatus::default()
        })
    }
}

fn add_rule_hits(stats: &mut BTreeMap<&'static str, Box<RawValue>>, firewall: &Firewall) {
    let hits = firewall.rule_hits();
    let lists = [
        ("blocklist", json(&hits.blocklist)),
        ("allowlist", json(&hits.allowlist)),
        ("port_policies", json(&hits.port_policies)),
        ("egress_blocklist", json(&hits.egress_blocklist)),
    ];
    stats.extend(
        lists
            .into_iter()
            .filter_map(|(name, list)| Some((name, list?))),
    );
}

/// A part that cannot be written as JSON is left out.
fn json<T: Serialize + ?Sized>(part: &T) -> Option<Box<RawValue>> {
    to_raw_value(part).ok()
}
