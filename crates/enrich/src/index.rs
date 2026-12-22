//! The known containers and pods, and which container each cgroup belongs to.

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
};

use wafio_host_model::trace::ContainerInfo;

use crate::{
    cgroup::Identity,
    kubernetes::{self, Pods},
};

/// The cgroups remembered as outside every container; forgotten when full.
pub(crate) const MAX_UNMATCHED: usize = 8192;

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
    unmatched: HashSet<u64>,
    pods: Pods,
}

impl Index {
    pub(crate) fn lookup(&self, cgroup_id: u64) -> Option<&Arc<ContainerInfo>> {
        Some(&self.entries.get(self.by_cgroup.get(&cgroup_id)?)?.info)
    }

    /// An unknown id may be a sub-cgroup made since the last walk.
    pub(crate) fn wants_walk(&self, cgroup_id: u64) -> bool {
        !self.roots.is_empty() && !self.unmatched.contains(&cgroup_id)
    }

    pub(crate) fn roots(&self) -> &Roots {
        &self.roots
    }

    /// Takes a whole list of the runtime; `below` is what a walk of its roots found.
    pub(crate) fn replace(&mut self, containers: Vec<Container>, below: HashMap<u64, Arc<str>>) {
        self.entries.clear();
        self.roots.clear();
        self.by_cgroup.clear();
        self.unmatched.clear();
        for container in containers {
            self.insert(container);
        }
        for (cgroup_id, owner) in below {
            self.by_cgroup.entry(cgroup_id).or_insert(owner);
        }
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
        self.entries.insert(key.clone(), Entry { container, info });
        key
    }

    pub(crate) fn remove(&mut self, id: &str) {
        let Some(key) = short_id(id) else { return };
        if self.entries.remove(key).is_some() {
            self.roots.retain(|_, owner| &**owner != key);
            self.by_cgroup.retain(|_, owner| &**owner != key);
        }
    }

    /// Takes what a walk found for the ids in `missed`: the others of them belong to no container.
    pub(crate) fn settle(&mut self, found: HashMap<u64, Arc<str>>, missed: Vec<u64>) {
        for (cgroup_id, owner) in found {
            if self.entries.contains_key(&owner) {
                self.by_cgroup.entry(cgroup_id).or_insert(owner);
            }
        }
        for cgroup_id in missed {
            if self.by_cgroup.contains_key(&cgroup_id) {
                continue;
            }
            if self.unmatched.len() >= MAX_UNMATCHED {
                self.unmatched.clear();
            }
            self.unmatched.insert(cgroup_id);
        }
    }

    pub(crate) fn set_pods(&mut self, pods: Pods) {
        self.pods = pods;
        for entry in self.entries.values_mut() {
            let info = with_pod(&entry.container, &self.pods);
            if info != entry.info {
                entry.info = info;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn get(&self, short_id: &str) -> Option<(&Container, &ContainerInfo)> {
        let entry = self.entries.get(short_id)?;
        Some((&entry.container, &entry.info))
    }

    #[cfg(test)]
    pub(crate) fn owner(&self, cgroup_id: u64) -> Option<&Container> {
        Some(&self.entries.get(self.by_cgroup.get(&cgroup_id)?)?.container)
    }
}
