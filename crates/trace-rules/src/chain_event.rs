//! The part of an event that chain conditions read.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{borrow::Cow, net::IpAddr};

use wafio_host_model::{
    Timestamp,
    trace::{Category, Severity, TraceEvent},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainEvent<'a> {
    pub name: &'a str,
    pub category: Category,
    pub severity: Severity,
    pub comm: &'a str,
    pub parent_comm: &'a str,
    pub filename: Cow<'a, str>,
    pub address: Option<IpAddr>,
    pub exe_verified: bool,
    pub pid: u32,
    pub process_start_ns: u64,
    pub cgroup_id: u64,
    pub timestamp: Timestamp,
}

impl<'a> ChainEvent<'a> {
    /// The event as the kernel reported it, without classification.
    pub fn unclassified(event: &'a TraceEvent) -> Self {
        todo!()
    }
}
