//! The known containers and pods, and which container each cgroup belongs to.

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
};

use tokio::time::Instant;
use wafio_host_model::trace::ContainerInfo;

use crate::{
    cgroup::Identity,
    cgroupfs::WALK_BUDGET,
    kubernetes::{self, Pods},
};

/// The cgroups remembered as outside every container; forgotten when full.
pub(crate) const MAX_UNMATCHED: usize = 8192;

/// Past this many, the ids no walk finds any more are dropped: without a list from the runtime nothing else forgets a
/// removed sub-cgroup.
pub(crate) const MAX_CGROUPS: usize = 65_536;

/// The 12 characters events carry, and the length from which pod lists and events are matched.
pub(crate) fn short_id(id: &str) -> Option<&str> {
    id.get(..12)
}

#[derive(Clone, Debug)]
pub(crate) struct Container {
    /// The runtime's whole id.
    pub(crate) id: Box<str>,
    /// What the runtime says, before the pod list.
    pub(crate) info: ContainerInfo,
    pub(crate) cgroup: Identity,
}

/// Cgroup roots, each with the short id of its container.
pub(crate) type Roots = HashMap<PathBuf, Arc<str>>;

pub(crate) fn roots_of(containers: &[Container]) -> Roots {
    containers
        .iter()
        .filter_map(|c| Some((c.cgroup.root.clone()?, Arc::from(&*c.info.id))))
        .collect()
}

struct Entry {
    container: Container,
    /// What lookups hand out: `container.info` with the pod list applied.
    info: Arc<ContainerInfo>,
    /// Gone from the runtime. Its cgroups stay until the next list, for the events it left behind.
    ended: bool,
}

fn with_pod(container: &Container, pods: &Pods) -> Arc<ContainerInfo> {
    let mut info = container.info.clone();
    if let Some(pod) = kubernetes::find(pods, &container.id) {
        info.pod = pod.name.clone();
        info.namespace = pod.namespace.clone();
        info.service_account = pod.service_account.clone();
    }
    Arc::new(info)
}

#[derive(Default)]
pub(crate) struct Index {
    /// By short id.
    entries: HashMap<Arc<str>, Entry>,
    roots: Roots,
    by_cgroup: HashMap<u64, Arc<str>>,
    /// When each was found to be no container's.
    unmatched: HashMap<u64, Instant>,
    pods: Pods,
    /// No runtime answered when the sockets were first tried, and none has since.
    no_runtime: bool,
    /// The last walks did not reach every cgroup of a container.
    cut: bool,
}

impl Index {
    pub(crate) fn lookup(&self, cgroup_id: u64) -> Option<&Arc<ContainerInfo>> {
        Some(&self.entries.get(self.by_cgroup.get(&cgroup_id)?)?.info)
    }

    /// The container with this whole id.
    pub(crate) fn container(&self, id: &str) -> Option<&Container> {
        let entry = self.entries.get(short_id(id)?)?;
        (&*entry.container.id == id).then_some(&entry.container)
    }

    pub(crate) fn marked(&self, cgroup_id: u64) -> Option<Instant> {
        self.unmatched.get(&cgroup_id).copied()
    }

    pub(crate) fn no_runtime(&self) -> bool {
        self.no_runtime
    }

    pub(crate) fn set_no_runtime(&mut self) {
        self.no_runtime = true;
    }

    pub(crate) fn cut(&self) -> bool {
        self.cut
    }

    /// Says so when walks start to be cut, not at each one.
    pub(crate) fn set_cut(&mut self, cut: bool) {
        if cut && !self.cut {
            tracing::warn!(
                "[container] a container has more than {WALK_BUDGET} cgroups: events of the others are attributed \
                 through their process, and are not once it has exited"
            );
        }
        self.cut = cut;
    }

    /// An unknown id may be a sub-cgroup made since the last walk.
    pub(crate) fn wants_walk(&self, cgroup_id: u64) -> bool {
        !self.roots.is_empty() && !self.unmatched.contains_key(&cgroup_id)
    }

    pub(crate) fn roots(&self) -> &Roots {
        &self.roots
    }

    /// Takes a whole list of the runtime; `below` is what a walk of its roots found. Returns the maps before, which can
    /// take long to drop.
    pub(crate) fn replace(
        &mut self,
        containers: Vec<Container>,
        below: HashMap<u64, Arc<str>>,
    ) -> impl Sized + use<> {
        let before = (
            std::mem::take(&mut self.entries),
            std::mem::replace(&mut self.by_cgroup, below),
            std::mem::take(&mut self.unmatched),
        );
        self.roots.clear();
        self.no_runtime = false;
        // An init id wins over what the walk said of it.
        for container in containers {
            self.insert(container);
        }
        before
    }

    /// Adds or replaces one container; `below` are the cgroups under its root.
    pub(crate) fn add(&mut self, container: Container, below: Vec<u64>) {
        let key = self.insert(container);
        for cgroup_id in below {
            self.by_cgroup.insert(cgroup_id, key.clone());
        }
        self.unmatched.clear();
    }

    fn insert(&mut self, container: Container) -> Arc<str> {
        let key: Arc<str> = Arc::from(&*container.info.id);
        if let Some(root) = &container.cgroup.root {
            self.roots.insert(root.clone(), key.clone());
        }
        if let Some(init) = container.cgroup.init {
            self.by_cgroup.insert(init, key.clone());
        }
        let info = with_pod(&container, &self.pods);
        let entry = Entry {
            container,
            info,
            ended: false,
        };
        self.entries.insert(key.clone(), entry);
        key
    }

    /// Cgroup ids are not used again, so those of an ended container can stay without naming anything else.
    pub(crate) fn remove(&mut self, id: &str) {
        let Some(key) = short_id(id) else { return };
        if let Some(entry) = self.entries.get_mut(key) {
            entry.ended = true;
            self.roots.retain(|_, owner| &**owner != key);
        }
    }

    /// Takes what a walk found for the ids in `missed`: the others of them belong to no container.
    pub(crate) fn settle(&mut self, found: HashMap<u64, Arc<str>>, missed: Vec<u64>) {
        for (&cgroup_id, owner) in &found {
            if self.entries.contains_key(owner) {
                self.by_cgroup.entry(cgroup_id).or_insert(owner.clone());
            }
        }
        if self.by_cgroup.len() > MAX_CGROUPS {
            let entries = self.entries.values();
            let inits: HashSet<u64> = entries.filter_map(|e| e.container.cgroup.init).collect();
            self.by_cgroup
                .retain(|id, _| found.contains_key(id) || inits.contains(id));
        }
        for cgroup_id in missed {
            if self.by_cgroup.contains_key(&cgroup_id) {
                continue;
            }
            if self.unmatched.len() >= MAX_UNMATCHED {
                self.unmatched.clear();
            }
            self.unmatched.entry(cgroup_id).or_insert_with(Instant::now);
        }
    }

    /// Returns the list before, for the caller to drop once the index is unlocked.
    pub(crate) fn set_pods(&mut self, pods: Pods) -> Pods {
        let before = std::mem::replace(&mut self.pods, pods);
        for entry in self.entries.values_mut() {
            let info = with_pod(&entry.container, &self.pods);
            if info != entry.info {
                entry.info = info;
            }
        }
        before
    }

    #[cfg(test)]
    pub(crate) fn get(&self, short_id: &str) -> Option<(&Container, &ContainerInfo)> {
        let entry = self.entries.get(short_id).filter(|entry| !entry.ended)?;
        Some((&entry.container, &entry.info))
    }

    #[cfg(test)]
    pub(crate) fn owner(&self, cgroup_id: u64) -> Option<&Container> {
        Some(&self.entries.get(self.by_cgroup.get(&cgroup_id)?)?.container)
    }
}
