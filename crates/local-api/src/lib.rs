//! The HTTP API on the loopback address, for tools on the host.
//!
//! Every route but `/healthz` needs the token of this run, which only root and one group can read. A second token
//! opens the jail push and nothing else.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod connections;
mod error;
mod firewall_changes;
mod firewall_reads;
mod jail_push;
mod refusals;
mod request;
mod response;
mod router;
mod server;
mod sources;
mod sse;
mod token;
mod trace_routes;
mod write_deadline;

pub use error::{ServeError, TokenError};
pub use server::{Services, serve};
pub use token::LocalToken;

#[cfg(test)]
mod tests;
