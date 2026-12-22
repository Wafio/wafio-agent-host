#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::sync::{Arc, RwLock};

use wafio_host_model::trace::ContainerInfo;

use crate::{SocketList, index::Index};

/// Clones share the known containers.
#[derive(Clone)]
pub struct Containers {
    index: Arc<RwLock<Index>>,
}

impl Containers {
    /// The future keeps the containers current until it is dropped.
    pub fn start(sockets: SocketList) -> (Self, impl Future<Output = ()> + Send) {
        let containers = Self {
            index: Arc::default(),
        };
        (containers, async move { todo!() })
    }

    /// Answers from memory, for the ring threads. `None` for a host process and for a container not seen yet.
    pub fn lookup(&self, cgroup_id: u64) -> Option<Arc<ContainerInfo>> {
        todo!()
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Containers>();
};
