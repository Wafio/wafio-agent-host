//! The host agent: the host firewall and runtime security of one Linux server.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod adapters;
mod cli;
mod fetch_data;
mod log;
mod lsm_boot;
mod metrics;
mod run;
mod settings;

use std::process::ExitCode;

fn main() -> ExitCode {
    std::hint::black_box(wafio_host_brand::MARKER);
    todo!()
}
