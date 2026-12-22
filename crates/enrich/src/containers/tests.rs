use std::fs;

use serde::Deserialize;
use tempfile::TempDir;
use tokio::{task::yield_now, time::advance};
use wafio_host_golden::{Case, load};

use super::*;
use crate::testing::{ID_A, inode, mkdirs};

/// A tree with one running container whose init sits in `init.scope` below the cgroup its runtime made.
struct Host {
    fs: TempDir,
    containers: Containers,
    scope: String,
}

impl Host {
    fn new() -> Self {
        let fs = tempfile::tempdir().unwrap();
        let scope = format!("/system.slice/docker-{ID_A}.scope");
        let init = format!("{scope}/init.scope");
        mkdirs(
            fs.path(),
            &[
                init.clone(),
                format!("{scope}/system.slice/nginx.service"),
                "/system.slice/sshd.service".into(),
            ],
        );
        fs::create_dir(fs.path().join("4242")).unwrap();
        fs::write(fs.path().join("4242/cgroup"), format!("0::{init}\n")).unwrap();
        let containers = Containers::over(fs.path().into(), fs.path().into());
        containers.shared.add(Description {
            id: ID_A.into(),
            pid: 4242,
            ..Description::default()
        });
        Self {
            fs,
            containers,
            scope,
        }
    }

    fn inode(&self, dir: &str) -> u64 {
        inode(self.fs.path(), dir)
    }

    /// The short id of the container that owns a cgroup.
    fn owner(&self, cgroup_id: u64) -> Option<String> {
        let found = self.containers.lookup(cgroup_id);
        found.map(|info| info.id.to_string())
    }
}

/// Lets the rescan task run without moving the clock.
async fn settle() {
    for _ in 0..16 {
        yield_now().await;
    }
}

#[test]
fn attribution_matches_the_golden_file() {
    #[derive(Deserialize)]
    struct Tree {
        dirs: Vec<String>,
        containers: Vec<Known>,
        lookups: Vec<String>,
    }
    #[derive(Deserialize)]
    struct Known {
        id: String,
        root: String,
        init: Vec<String>,
    }
    for case in load::<Vec<Case<Tree>>>("cgroup_attribution") {
        let fs = tempfile::tempdir().unwrap();
        mkdirs(fs.path(), &case.input.dirs);
        let containers: Vec<_> = case
            .input
            .containers
            .iter()
            .map(|known| Container {
                id: known.id.as_str().into(),
                info: ContainerInfo {
                    id: known.id[..12].into(),
                    ..ContainerInfo::default()
                },
                cgroup: Identity {
                    root: (!known.root.is_empty()).then(|| PathBuf::from(&known.root)),
                    init: known.init.first().map(|dir| inode(fs.path(), dir)),
                },
            })
            .collect();
        let below = cgroupfs::owners(fs.path(), &index::roots_of(&containers));
        let mut index = Index::default();
        index.replace(containers, below);
        let owners: Vec<_> = case
            .input
            .lookups
            .iter()
            .map(|dir| index.owner(inode(fs.path(), dir)))
            .map(|owner| owner.map_or("", |container| &container.id))
            .collect();
        case.check(&owners);
    }
}

#[test]
fn a_sibling_sub_cgroup_belongs_to_the_container_and_a_host_service_does_not() {
    let host = Host::new();
    let short = Some(ID_A[..12].to_owned());
    for dir in ["/init.scope", "", "/system.slice/nginx.service"] {
        let cgroup_id = host.inode(&format!("{}{dir}", host.scope));
        assert_eq!(host.owner(cgroup_id), short, "{dir}");
    }
    assert_eq!(host.owner(host.inode("/system.slice/sshd.service")), None);
    assert_eq!(host.owner(0), None);
}

#[tokio::test(start_paused = true)]
async fn an_unknown_id_is_walked_for_once_and_walks_are_rate_limited() {
    let host = Host::new();
    let shared = host.containers.shared.clone();
    let rescan = tokio::spawn(async move { shared.rescan().await });
    let inner = format!("{}/docker/inner", host.scope);
    mkdirs(host.fs.path(), &[inner.as_str()]);
    let inner = host.inode(&inner);
    assert_eq!(host.owner(inner), None, "a lookup never walks");
    settle().await;
    assert_eq!(host.owner(inner).as_deref(), Some(&ID_A[..12]));

    // Right after that walk, the next one waits.
    let late = format!("{}/late", host.scope);
    mkdirs(host.fs.path(), &[late.as_str()]);
    let late = host.inode(&late);
    let sshd = host.inode("/system.slice/sshd.service");
    assert_eq!(host.owner(late), None);
    assert_eq!(host.owner(sshd), None);
    settle().await;
    assert_eq!(host.owner(late), None);

    advance(RESCAN_INTERVAL).await;
    settle().await;
    assert_eq!(host.owner(late).as_deref(), Some(&ID_A[..12]));
    // Known to be outside every container: not asked for again.
    assert_eq!(host.owner(sshd), None);
    assert!(host.containers.shared.missed().is_empty());
    rescan.abort();
}

#[test]
fn a_removed_container_takes_its_sub_cgroups_along() {
    let host = Host::new();
    let sibling = host.inode(&format!("{}/system.slice/nginx.service", host.scope));
    assert!(host.owner(sibling).is_some());
    host.containers.shared.write().remove(ID_A);
    assert_eq!(host.owner(sibling), None);
    assert_eq!(
        host.owner(host.inode(&format!("{}/init.scope", host.scope))),
        None
    );
    // Without a container there is nothing to walk for.
    assert!(host.containers.shared.missed().is_empty());
}

#[test]
fn unknown_ids_are_bounded_while_they_wait() {
    let host = Host::new();
    for cgroup_id in 1..=u64::try_from(MAX_MISSED).unwrap() + 100 {
        host.containers.lookup(u64::MAX - cgroup_id);
    }
    assert_eq!(host.containers.shared.missed().len(), MAX_MISSED);
}

#[test]
fn a_full_set_of_host_cgroups_is_forgotten_and_started_over() {
    let host = Host::new();
    let mut index = host.containers.shared.write();
    let last = u64::try_from(index::MAX_UNMATCHED).unwrap() + 1;
    index.settle(std::collections::HashMap::new(), (1..=last).collect());
    assert!(index.wants_walk(1), "forgotten when the set was full");
    assert!(!index.wants_walk(last));
}
