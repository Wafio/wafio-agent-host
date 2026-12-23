use std::{fs, thread};

use serde::Deserialize;
use tempfile::TempDir;
use tokio::{task::yield_now, time::advance};
use wafio_host_golden::{Case, load};

use super::*;
use crate::testing::{ID_A, ID_B, inode, mkdirs};

/// Writes the cgroup file of a process.
fn process(proc: &Path, pid: u32, cgroup: &str) {
    fs::create_dir_all(proc.join(pid.to_string())).unwrap();
    fs::write(proc.join(format!("{pid}/cgroup")), format!("0::{cgroup}\n")).unwrap();
}

/// The container of the tree's init process.
fn description() -> Description {
    Description {
        id: ID_A.into(),
        pid: 4242,
        inspected: true,
        ..Description::default()
    }
}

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
        process(fs.path(), 4242, &init);
        let containers = Containers::over(fs.path().into(), fs.path().into());
        containers.shared.add(description());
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

/// Lets the rescan task and a walk it starts run, without moving the clock.
async fn settle() {
    for _ in 0..50 {
        yield_now().await;
        thread::sleep(Duration::from_millis(1));
    }
}

/// Waits, in real time, until the rescan task has placed everything asked so far.
async fn walked(shared: &Shared) {
    for _ in 0..10_000 {
        yield_now().await;
        if shared.missed().is_empty() && shared.walks.try_lock().is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(1));
    }
    panic!("never walked");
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
        let below = cgroupfs::owners(fs.path(), &index::roots_of(&containers)).0;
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
    walked(&host.containers.shared).await;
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
    walked(&host.containers.shared).await;
    assert_eq!(host.owner(late).as_deref(), Some(&ID_A[..12]));
    // Known to be outside every container: not asked for again.
    assert_eq!(host.owner(sshd), None);
    assert!(host.containers.shared.missed().is_empty());
    rescan.abort();
}

#[test]
fn a_removed_container_keeps_its_cgroups_until_the_next_list() {
    let host = Host::new();
    let sibling = host.inode(&format!("{}/system.slice/nginx.service", host.scope));
    host.containers.shared.write().remove(ID_A);
    // Events still queued get their container.
    assert_eq!(host.owner(sibling).as_deref(), Some(&ID_A[..12]));
    // Without a running container there is nothing to walk for.
    assert_eq!(host.owner(u64::MAX), None);
    assert!(host.containers.shared.missed().is_empty());

    host.containers.shared.replace(Vec::new());
    assert_eq!(host.owner(sibling), None);
}

#[test]
fn a_list_or_a_new_container_takes_back_what_was_marked_as_the_hosts() {
    let add: fn(&Shared) = |shared| shared.add(description());
    let replace: fn(&Shared) = |shared| shared.replace(vec![description()]);
    for take in [add, replace] {
        let host = Host::new();
        host.containers.shared.replace(Vec::new());
        let init = host.inode(&format!("{}/init.scope", host.scope));
        let marked = vec![init, u64::MAX];
        host.containers
            .shared
            .write()
            .settle(HashMap::new(), marked);
        take(&host.containers.shared);
        assert_eq!(host.owner(init).as_deref(), Some(&ID_A[..12]));
        assert!(host.containers.shared.read().wants_walk(u64::MAX));
    }
}

#[test]
fn an_outer_container_leaves_a_nested_one_its_cgroups() {
    let fs = tempfile::tempdir().unwrap();
    let outer = format!("/system.slice/docker-{ID_A}.scope");
    let inner = format!("{outer}/docker/{ID_B}");
    let worker = format!("{inner}/worker");
    mkdirs(fs.path(), &[worker.as_str()]);
    process(fs.path(), 1, &outer);
    process(fs.path(), 2, &inner);
    let containers = Containers::over(fs.path().into(), fs.path().into());
    for (id, pid) in [(ID_B, 2), (ID_A, 1)] {
        containers.shared.add(Description {
            id: id.into(),
            pid,
            ..Description::default()
        });
    }
    for (dir, id) in [(&outer, ID_A), (&inner, ID_B), (&worker, ID_B)] {
        let info = containers.lookup(inode(fs.path(), dir)).unwrap();
        assert_eq!(&*info.id, &id[..12], "{dir}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_cgroup_past_the_walk_budget_is_placed_by_its_process_and_not_taken_for_the_hosts() {
    let host = Host::new();
    let shared = host.containers.shared.clone();
    // With this many directories at the first level, every one below them is past the budget of a walk.
    let wide: Vec<_> = (0..4096).map(|n| format!("{}/{n}", host.scope)).collect();
    mkdirs(host.fs.path(), &wide);
    let deep = format!("{}/0/deep", host.scope);
    let other = format!("{}/1/deep", host.scope);
    let sshd = "/system.slice/sshd.service".to_owned();
    mkdirs(host.fs.path(), &[deep.as_str(), other.as_str()]);
    process(host.fs.path(), 7001, &deep);
    process(host.fs.path(), 7002, &sshd);
    let [deep, other, sshd] = [&deep, &other, &sshd].map(|dir| host.inode(dir));
    let rescan = tokio::spawn(async move { shared.rescan().await });

    assert_eq!(host.owner(other), None);
    assert_eq!(host.owner(sshd), None);
    walked(&host.containers.shared).await;
    {
        let index = host.containers.shared.read();
        assert!(index.wants_walk(other) && index.wants_walk(sshd));
        assert!(index.cut());
    }

    // The process 7002 sits in the cgroup of sshd, so it says nothing about `other`.
    for (cgroup_id, pid) in [(deep, 7001), (other, 7002), (sshd, 7002)] {
        host.containers.place(cgroup_id, pid);
    }
    advance(RESCAN_INTERVAL).await;
    walked(&host.containers.shared).await;
    advance(RESCAN_INTERVAL).await;
    let place = |cgroup_id, pid| host.containers.place(cgroup_id, pid);
    assert!(matches!(place(deep, 7001), Placement::Container(_)));
    assert!(matches!(place(sshd, 7002), Placement::Host));
    assert!(matches!(place(other, 7002), Placement::Unknown));
    rescan.abort();
}

#[tokio::test(start_paused = true)]
async fn only_an_old_mark_or_a_host_without_a_runtime_says_no_container() {
    let host = Host::new();
    let fs = host.fs.path();
    let running_none = Containers::over(fs.into(), fs.into());
    running_none.shared.replace(Vec::new());
    for containers in [&host.containers, &running_none] {
        assert!(matches!(containers.place(u64::MAX, 1), Placement::Unknown));
        assert!(matches!(containers.place(0, 1), Placement::Host));
    }

    host.containers
        .shared
        .write()
        .settle(HashMap::new(), vec![u64::MAX]);
    assert!(matches!(
        host.containers.place(u64::MAX, 1),
        Placement::Unknown
    ));
    advance(RESCAN_INTERVAL).await;
    assert!(matches!(
        host.containers.place(u64::MAX, 1),
        Placement::Host
    ));

    let without = Containers::over(fs.into(), fs.into());
    without.shared.write().set_no_runtime();
    assert!(matches!(without.place(u64::MAX, 1), Placement::Host));
    without.shared.replace(Vec::new());
    assert!(matches!(without.place(u64::MAX, 1), Placement::Unknown));
}

#[test]
fn the_first_events_of_a_new_container_get_it_once_the_runtime_reports_it() {
    for marked in [false, true] {
        let host = Host::new();
        host.containers.shared.replace(Vec::new());
        let init = host.inode(&format!("{}/init.scope", host.scope));
        if marked {
            let mut index = host.containers.shared.write();
            index.settle(HashMap::new(), vec![init]);
        }
        let stored = host.containers.place(init, 4242);
        assert!(matches!(stored, Placement::Unknown), "{marked}");
        host.containers.shared.add(description());
        assert_eq!(host.owner(init).as_deref(), Some(&ID_A[..12]), "{marked}");
    }
}

#[tokio::test]
#[expect(clippy::await_holding_lock, reason = "it stands for a walk")]
async fn a_walk_in_progress_holds_up_neither_the_runtime_nor_a_lookup() {
    let host = Host::new();
    let shared = host.containers.shared.clone();
    let init = host.inode(&format!("{}/init.scope", host.scope));
    let walk = shared.walking();
    let changes = tokio::spawn({
        let shared = shared.clone();
        async move {
            shared.off_worker(|s| s.add(description())).await;
            shared.off_worker(|s| s.replace(Vec::new())).await;
        }
    });
    // There is one worker thread: this returns only if the change waits on another.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(host.owner(init).is_some(), "the list waits for the walk");
    drop(walk);
    changes.await.unwrap();
    assert_eq!(host.owner(init), None);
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
fn ids_no_walk_finds_any_more_are_dropped_past_a_limit() {
    let host = Host::new();
    let init = host.inode(&format!("{}/init.scope", host.scope));
    let sibling = host.inode(&format!("{}/system.slice/nginx.service", host.scope));
    let owner: Arc<str> = ID_A[..12].into();
    let many = u64::try_from(index::MAX_CGROUPS).unwrap();
    let removed = (1..=many).map(|n| (u64::MAX - n, owner.clone())).collect();
    let mut index = host.containers.shared.write();
    index.settle(removed, Vec::new());
    assert!(index.lookup(u64::MAX - 1).is_some());

    index.settle(HashMap::from([(sibling, owner)]), Vec::new());
    assert!(index.lookup(u64::MAX - 1).is_none());
    assert!(index.lookup(init).is_some() && index.lookup(sibling).is_some());
}

#[test]
fn a_full_set_of_host_cgroups_is_forgotten_and_started_over() {
    let host = Host::new();
    let mut index = host.containers.shared.write();
    let last = u64::try_from(index::MAX_UNMATCHED).unwrap() + 1;
    index.settle(HashMap::new(), (1..=last).collect());
    assert!(index.wants_walk(1), "forgotten when the set was full");
    assert!(!index.wants_walk(last));
}
