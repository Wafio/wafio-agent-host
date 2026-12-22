//! The HTTP API on the loopback address, for tools on the host.
//!
//! Every route but `/healthz` needs the token of this run, which only root and one group can read.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod error;
mod firewall_changes;
mod firewall_reads;
mod request;
mod response;
mod router;
mod server;
mod sse;
mod token;
mod trace_routes;

pub use error::{ServeError, TokenError};
pub use server::{Services, serve};
pub use token::LocalToken;
