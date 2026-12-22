//! Which container and pod a cgroup belongs to, from the container runtime's socket and the Kubernetes API.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod cgroup;
mod containers;
mod docker;
mod http;
mod index;
mod kubernetes;
mod sockets;

pub use containers::Containers;
pub use sockets::{KubernetesApi, SocketList};
