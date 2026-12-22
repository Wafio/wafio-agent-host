//! Which container and pod a cgroup belongs to, from the container runtime's socket and the Kubernetes API.

#![forbid(unsafe_code)]

mod cgroup;
mod containers;
mod docker;
mod http;
mod index;
mod kubernetes;
mod sockets;

pub use containers::Containers;
pub use sockets::{KubernetesApi, SocketList};
