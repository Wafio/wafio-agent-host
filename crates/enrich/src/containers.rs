//! The handle the trace pipeline asks, and the state behind it.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::Duration,
};

use tokio::{sync::Notify, task::spawn_blocking, time::sleep};
use wafio_host_model::trace::ContainerInfo;

use crate::{
    SocketList,
    cgroup::{self, Identity},
    cgroupfs,
    docker::Description,
    index::{self, Container, Index},
    kubernetes, runtime,
};

/// The shortest time between two walks that unknown cgroup ids cause, and the age at which "no container's" is an
/// answer: a walk can run before the runtime reports a container that has just started.
const RESCAN_INTERVAL: Duration = Duration::from_secs(2);

/// The unknown ids that wait for a walk; one dropped here is asked for again by its next event.
const MAX_MISSED: usize = 8192;

/// What is known of the cgroup of an event.
#[derive(Clone, Debug)]
pub enum Placement {
    Container(Arc<ContainerInfo>),
    /// No container's.
    Host,
    /// Not placed yet: ask again later.
    Unknown,
}

/// Clones share the known containers.
#[derive(Clone)]
pub struct Containers {
    pub(crate) shared: Arc<Shared>,
}

pub(crate) struct Shared {
    index: RwLock<Index>,
    /// Each with the process of one of its events, 0 when not known.
    missed: Mutex<HashMap<u64, u32>>,
    miss: Notify,
    /// Held for a whole walk and the change it leads to, so that a walk begun before a container was added cannot mark
    /// that container's cgroups as the host's. Lookups never take it.
    walks: Mutex<()>,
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
                walks: Mutex::default(),
                cgroup_mount,
                proc,
            }),
        }
    }

    /// Answers from memory, for the ring threads. `None` for a host process and for a container not seen yet.
    pub fn lookup(&self, cgroup_id: u64) -> Option<Arc<ContainerInfo>> {
        match self.place(cgroup_id, 0) {
            Placement::Container(info) => Some(info),
            Placement::Host | Placement::Unknown => None,
        }
    }

    /// Like [`Containers::lookup`], and tells a host process from one not placed yet. `pid` is the process of the event,
    /// 0 when not known: it places a cgroup that the walk of a large container does not reach.
    pub fn place(&self, cgroup_id: u64, pid: u32) -> Placement {
        if cgroup_id == 0 {
            return Placement::Host;
        }
        {
            let index = self.shared.read();
            if let Some(info) = index.lookup(cgroup_id) {
                return Placement::Container(info.clone());
            }
            let marked = index.marked(cgroup_id);
            if index.no_runtime() || marked.is_some_and(|at| at.elapsed() >= RESCAN_INTERVAL) {
                return Placement::Host;
            }
            if !index.wants_walk(cgroup_id) {
                return Placement::Unknown;
            }
        }
        self.shared.ask(cgroup_id, pid);
        Placement::Unknown
    }
}

impl Shared {
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, Index> {
        self.index.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn write(&self) -> RwLockWriteGuard<'_, Index> {
        self.index.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn missed(&self) -> MutexGuard<'_, HashMap<u64, u32>> {
        self.missed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn walking(&self) -> MutexGuard<'_, ()> {
        self.walks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ask(&self, cgroup_id: u64, pid: u32) {
        let mut missed = self.missed();
        if let Some(known) = missed.get_mut(&cgroup_id) {
            if pid != 0 {
                *known = pid;
            }
        } else if missed.len() < MAX_MISSED {
            missed.insert(cgroup_id, pid);
            self.miss.notify_one();
        }
    }

    /// Runs work that reads the cgroup tree off the runtime's workers. `None` only while the runtime shuts down.
    pub(crate) async fn off_worker<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Self) -> T + Send + 'static,
    ) -> Option<T> {
        let shared = self.clone();
        spawn_blocking(move || work(&shared)).await.ok()
    }

    /// Takes a whole list of the runtime.
    pub(crate) fn replace(&self, listed: Vec<Description>) {
        let _walk = self.walking();
        let containers: Vec<_> = listed.into_iter().map(|d| self.listed(d)).collect();
        let (below, cut) = cgroupfs::owners(&self.cgroup_mount, &index::roots_of(&containers));
        // The maps before are dropped after the lock, which the ring threads wait for.
        let _before = {
            let mut index = self.write();
            index.set_cut(cut);
            index.replace(containers, below)
        };
    }

    /// A container whose inspect failed keeps the cgroup and privilege known before.
    fn listed(&self, description: Description) -> Container {
        let inspected = description.inspected;
        let mut container = self.container(description);
        if !inspected && let Some(known) = self.read().container(&container.id) {
            container.cgroup = known.cgroup.clone();
            container.info.privileged = known.info.privileged;
        }
        container
    }

    /// Takes one container that started or changed.
    pub(crate) fn add(&self, description: Description) {
        let _walk = self.walking();
        let container = self.container(description);
        let (below, cut) = match &container.cgroup.root {
            Some(root) => {
                let mut roots = self.read().roots().clone();
                roots.insert(root.clone(), Arc::from(&*container.info.id));
                cgroupfs::owned_below(&self.cgroup_mount, root, &roots)
            }
            None => (Vec::new(), false),
        };
        let mut index = self.write();
        let cut = cut || index.cut();
        index.set_cut(cut);
        index.add(container, below);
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

    /// Places the ids no list knew: sub-cgroups made since.
    async fn rescan(self: &Arc<Self>) {
        loop {
            self.miss.notified().await;
            if self.off_worker(Self::walk_missed).await == Some(true) {
                sleep(RESCAN_INTERVAL).await;
            }
        }
    }

    /// Asks for the cgroup of each id's process, and walks the containers' cgroups for the rest.
    fn walk_missed(&self) -> bool {
        let _walk = self.walking();
        let missed = std::mem::take(&mut *self.missed());
        if missed.is_empty() {
            return false;
        }
        let roots = self.read().roots().clone();
        let mut found = HashMap::new();
        // Ids that are no container's unless `found` holds them.
        let mut outside = Vec::new();
        let mut unplaced = Vec::new();
        let mut cut_walk = None;
        for (cgroup_id, pid) in missed {
            match self.cgroup_of(pid, cgroup_id) {
                Some(path) => {
                    if let Some(owner) = cgroup::owner(&path, &roots) {
                        found.insert(cgroup_id, owner.clone());
                    }
                    outside.push(cgroup_id);
                }
                None => unplaced.push(cgroup_id),
            }
        }
        if !unplaced.is_empty() {
            let (walked, cut) = cgroupfs::owners(&self.cgroup_mount, &roots);
            found.extend(walked);
            // An id that a cut walk did not find may still be a container's.
            if !cut {
                outside.append(&mut unplaced);
            }
            cut_walk = Some(cut);
        }
        let mut index = self.write();
        if let Some(cut) = cut_walk {
            index.set_cut(cut);
        }
        index.settle(found, outside);
        true
    }

    /// The cgroup of `pid`, when it still is the one `cgroup_id` names.
    fn cgroup_of(&self, pid: u32, cgroup_id: u64) -> Option<PathBuf> {
        let (path, id) = cgroupfs::of_process(&self.proc, &self.cgroup_mount, pid)?;
        (id == cgroup_id).then_some(path)
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Containers>();
};

#[cfg(test)]
mod tests;
