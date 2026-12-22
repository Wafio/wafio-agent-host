//! The handle the trace pipeline asks, and the state behind it.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::Duration,
};

use tokio::{sync::Notify, time::sleep};
use wafio_host_model::trace::ContainerInfo;

use crate::{
    SocketList,
    cgroup::{self, Identity},
    cgroupfs,
    docker::Description,
    index::{self, Container, Index},
    kubernetes, runtime,
};

/// The shortest time between two walks that unknown cgroup ids cause.
const RESCAN_INTERVAL: Duration = Duration::from_secs(2);

/// The unknown ids that wait for a walk; one dropped here is asked for again by its next event.
const MAX_MISSED: usize = 8192;

/// Clones share the known containers.
#[derive(Clone)]
pub struct Containers {
    pub(crate) shared: Arc<Shared>,
}

pub(crate) struct Shared {
    index: RwLock<Index>,
    missed: Mutex<HashSet<u64>>,
    miss: Notify,
    cgroup_mount: PathBuf,
    proc: PathBuf,
}

impl Containers {
    /// The future keeps the containers current until it is dropped.
    pub fn start(sockets: SocketList) -> (Self, impl Future<Output = ()> + Send) {
        let mount = cgroupfs::mount(Path::new("/sys/fs/cgroup"));
        let containers = Self::over(mount, "/proc".into());
        let shared = containers.shared.clone();
        let maintain = async move {
            let pods = async {
                if let Some(api) = &sockets.kubernetes {
                    kubernetes::watch(&shared, api).await;
                }
            };
            tokio::join!(
                runtime::follow(&shared, &sockets.docker),
                shared.rescan(),
                pods
            );
        };
        (containers, maintain)
    }

    pub(crate) fn over(cgroup_mount: PathBuf, proc: PathBuf) -> Self {
        Self {
            shared: Arc::new(Shared {
                index: RwLock::default(),
                missed: Mutex::default(),
                miss: Notify::new(),
                cgroup_mount,
                proc,
            }),
        }
    }

    /// Answers from memory, for the ring threads. `None` for a host process and for a container not seen yet.
    pub fn lookup(&self, cgroup_id: u64) -> Option<Arc<ContainerInfo>> {
        if cgroup_id == 0 {
            return None;
        }
        {
            let index = self.shared.read();
            if let Some(info) = index.lookup(cgroup_id) {
                return Some(info.clone());
            }
            if !index.wants_walk(cgroup_id) {
                return None;
            }
        }
        let mut missed = self.shared.missed();
        if missed.len() < MAX_MISSED && missed.insert(cgroup_id) {
            self.shared.miss.notify_one();
        }
        None
    }
}

impl Shared {
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, Index> {
        self.index.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn write(&self) -> RwLockWriteGuard<'_, Index> {
        self.index.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn missed(&self) -> MutexGuard<'_, HashSet<u64>> {
        self.missed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes a whole list of the runtime.
    pub(crate) fn replace(&self, listed: Vec<Description>) {
        let containers: Vec<_> = listed.into_iter().map(|d| self.container(d)).collect();
        let below = cgroupfs::owners(&self.cgroup_mount, &index::roots_of(&containers));
        self.write().replace(containers, below);
    }

    /// Takes one container that started or changed.
    pub(crate) fn add(&self, description: Description) {
        let container = self.container(description);
        let below = match &container.cgroup.root {
            Some(root) => {
                let mut roots = self.read().roots().clone();
                roots.insert(root.clone(), Arc::from(&*container.info.id));
                cgroupfs::owned_below(&self.cgroup_mount, root, &roots)
            }
            None => Vec::new(),
        };
        self.write().add(container, below);
    }

    /// The runtime does not report cgroups: they come from the init process.
    fn container(&self, description: Description) -> Container {
        let cgroup = (description.pid != 0)
            .then(|| cgroupfs::of_process(&self.proc, &self.cgroup_mount, description.pid))
            .flatten()
            .map_or_else(Identity::default, |(path, id)| {
                cgroup::identity(&path, &description.id, id)
            });
        let short = index::short_id(&description.id).unwrap_or(&description.id);
        let info = ContainerInfo {
            id: short.into(),
            image: description.image.into(),
            name: description.name.into(),
            privileged: description.privileged,
            pod: description.pod.into(),
            namespace: description.namespace.into(),
            service_account: Box::default(),
        };
        Container {
            id: description.id.into(),
            info,
            cgroup,
        }
    }

    /// Walks the containers' cgroups again for ids no list knew: sub-cgroups made since.
    async fn rescan(&self) {
        loop {
            self.miss.notified().await;
            if self.walk_missed() {
                sleep(RESCAN_INTERVAL).await;
            }
        }
    }

    fn walk_missed(&self) -> bool {
        let missed: Vec<u64> = self.missed().drain().collect();
        if missed.is_empty() {
            return false;
        }
        let roots = self.read().roots().clone();
        let found = cgroupfs::owners(&self.cgroup_mount, &roots);
        self.write().settle(found, missed);
        true
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Containers>();
};

#[cfg(test)]
mod tests;
