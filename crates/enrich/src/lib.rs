//! Which container and pod a cgroup belongs to, from the container runtime's socket and the Kubernetes API.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod cgroup;
mod cgroupfs;
mod containers;
mod docker;
mod error;
mod http;
mod index;
mod json;
mod kubernetes;
mod runtime;
mod sockets;

#[cfg(test)]
mod testing;

pub use containers::{Containers, Placement};
pub use sockets::{KubernetesApi, SocketList};
