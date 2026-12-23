use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use wafio_host_bpf::{fake::FakeMap, fake::trace_maps};

use super::*;
use crate::testing::{Tree, settings, start_of};

/// A kernel map that says in which order it is written, and lets a test act just before a write.
struct Watched<K, V> {
    map: FakeMap<K, V>,
    name: &'static str,
    log: Arc<Mutex<Vec<String>>>,
    before_insert: Box<dyn FnMut() + Send>,
    unreadable: bool,
}

impl<K: Ord + Clone + Send + std::fmt::Debug, V: Clone + Send> Watched<K, V> {
    fn new(map: &FakeMap<K, V>, name: &'static str, log: &Arc<Mutex<Vec<String>>>) -> Box<Self> {
        Box::new(Self {
            map: map.clone(),
            name,
            log: Arc::clone(log),
            before_insert: Box::new(|| {}),
            unreadable: false,
        })
    }
}

impl<K: Ord + Clone + Send + std::fmt::Debug, V: Clone + Send> Map<K, V> for Watched<K, V> {
    fn get(&self, key: &K) -> Result<Option<V>, MapError> {
        self.map.get(key)
    }

    fn insert(&mut self, key: &K, value: &V) -> Result<(), MapError> {
        (self.before_insert)();
        let entry = if self.name == "budget" {
            format!("budget {key:?}")
        } else {
            self.name.to_owned()
        };
        self.log.lock().unwrap().push(entry);
        Map::insert(&mut self.map, key, value)
    }

    fn insert_new(&mut self, key: &K, value: &V) -> Result<bool, MapError> {
        Map::insert_new(&mut self.map, key, value)
    }

    fn remove(&mut self, key: &K) -> Result<bool, MapError> {
        self.log
            .lock()
            .unwrap()
            .push(format!("delete {}", self.name));
        Map::remove(&mut self.map, key)
    }

    fn for_each(&self, visit: &mut dyn FnMut(&K, &V)) -> Result<(), MapError> {
        if self.unreadable {
            return Err(MapError::Missing("test"));
        }
        self.map.for_each(visit)
    }

    fn capacity(&self) -> u32 {
        self.map.capacity()
    }
}

struct Fixture {
    tree: Arc<Tree>,
    core: Core,
    daemon: PathBuf,
    tgids: FakeMap<u32, u64>,
    images: FakeMap<ProtectedImageKey, ProtectedImage>,
    budget: FakeMap<u32, i64>,
    counts: Counts,
}

impl Fixture {
    /// One protected daemon, run by process 100.
    fn new() -> Self {
        let tree = Tree::new();
        let daemon = tree.file("sys/agentd", 0o755);
        tree.process(100, &daemon);
        let host = tree.host();
        let roster = Roster::new(&settings(&["agentd"], &[], true), &host.exe_dirs);
        Self {
            core: Core {
                host,
                roster,
                agent_pid: 9999,
            },
            tree: Arc::new(tree),
            daemon,
            tgids: FakeMap::new(1024),
            images: FakeMap::new(1024),
            budget: FakeMap::array(3),
            counts: Counts::default(),
        }
    }

    fn set(&self) -> KernelSet {
        KernelSet::new(ProtectMaps {
            tgids: Some(self.tgids.boxed()),
            images: Some(self.images.boxed()),
            fork_budget: Some(self.budget.boxed()),
        })
    }

    fn sync(&self, set: &mut KernelSet) -> usize {
        let leads = Leads::walk(&self.core.host, &self.core.roster);
        set.sync(&self.core, &leads, &self.counts).unwrap()
    }

    fn budget(&self) -> Vec<i64> {
        self.budget
            .entries()
            .into_iter()
            .map(|(_, value)| value)
            .collect()
    }
}

#[test]
fn a_sync_writes_the_start_ticks_and_removes_what_it_did_not_confirm() {
    let fixture = Fixture::new();
    let mut set = fixture.set();
    let mut kernel = fixture.tgids.boxed();
    // One stale entry, and one of a process forked after the scan began.
    kernel.insert(&50, &1).unwrap();
    kernel.insert(&51, &u64::MAX).unwrap();
    kernel.insert(&100, &7).unwrap();
    assert_eq!(fixture.sync(&mut set), 1);
    assert_eq!(
        fixture.tgids.entries(),
        [(51, u64::MAX), (100, start_of(100))]
    );
    assert_eq!(set.entries(), 2);
    assert_eq!(fixture.counts.entries.load(Ordering::Relaxed), 2);
    assert_eq!(fixture.images.entries().len(), 1);
    assert_eq!(set.image_count(), 1);
}

#[test]
fn images_go_in_before_the_ids_and_the_limit_before_the_budget() {
    let fixture = Fixture::new();
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut set = KernelSet::new(ProtectMaps {
        tgids: Some(Watched::new(&fixture.tgids, "tgid", &log)),
        images: Some(Watched::new(&fixture.images, "image", &log)),
        fork_budget: Some(Watched::new(&fixture.budget, "budget", &log)),
    });
    fixture.tgids.boxed().insert(&50, &1).unwrap();
    fixture.sync(&mut set);
    assert_eq!(
        *log.lock().unwrap(),
        ["image", "delete tgid", "tgid", "budget 2", "budget 0"]
    );
}

#[test]
fn children_are_inherited_only_once_allowed_and_with_images() {
    let fixture = Fixture::new();
    let mut set = fixture.set();
    fixture.sync(&mut set);
    assert_eq!(fixture.budget(), [0, 0, 0]);
    set.allow_inheritance(&fixture.counts);
    assert_eq!(fixture.budget(), [767, 0, 767]);
    fixture.sync(&mut set);
    assert_eq!(fixture.budget(), [767, 0, 767]);

    let mut without_images = KernelSet::new(ProtectMaps {
        tgids: Some(fixture.tgids.boxed()),
        images: None,
        fork_budget: Some(fixture.budget.boxed()),
    });
    without_images.allow_inheritance(&fixture.counts);
    fixture.sync(&mut without_images);
    assert_eq!(fixture.budget(), [0, 0, 0]);
}

#[test]
fn a_budget_map_of_two_slots_has_no_limit() {
    let fixture = Fixture::new();
    let budget = FakeMap::array(2);
    let mut set = KernelSet::new(ProtectMaps {
        tgids: Some(fixture.tgids.boxed()),
        images: Some(fixture.images.boxed()),
        fork_budget: Some(budget.boxed()),
    });
    set.allow_inheritance(&fixture.counts);
    fixture.sync(&mut set);
    assert_eq!(budget.entries(), [(0, 767), (1, 0)]);
}

#[test]
fn refused_forks_are_counted() {
    let fixture = Fixture::new();
    let mut set = fixture.set();
    fixture
        .budget
        .boxed()
        .insert(&FORK_BUDGET_REFUSED, &3)
        .unwrap();
    fixture.sync(&mut set);
    assert_eq!(fixture.counts.refused.load(Ordering::Relaxed), 3);
}

/// Runs a sync in which `change` happens between the scan and the write of the entry.
fn changed_before_the_write(change: impl Fn(&Tree) + Send + 'static) -> Vec<(u32, u64)> {
    let fixture = Fixture::new();
    let log = Arc::default();
    let mut tgids = Watched::new(&fixture.tgids, "tgid", &log);
    let tree = Arc::clone(&fixture.tree);
    tgids.before_insert = Box::new(move || change(&tree));
    let mut set = KernelSet::new(ProtectMaps {
        tgids: Some(tgids),
        images: Some(fixture.images.boxed()),
        fork_budget: None,
    });
    assert_eq!(fixture.sync(&mut set), 1);
    assert_eq!(set.entries(), fixture.tgids.entries().len());
    fixture.tgids.entries()
}

#[test]
fn a_process_that_changed_between_the_scan_and_the_write_is_dropped() {
    assert_eq!(changed_before_the_write(|_| {}), [(100, start_of(100))]);
    for change in [
        (|tree| tree.stat(100, 1, 0)) as fn(&Tree),
        |tree| tree.status(100, 1000, 2),
        |tree| tree.link("/proc/self/exe", "proc/100/exe"),
        |tree| fs::remove_dir_all(tree.path("proc/100")).unwrap(),
    ] {
        assert_eq!(changed_before_the_write(change), []);
    }
}

#[test]
fn a_write_that_fails_is_not_counted_as_an_entry() {
    let fixture = Fixture::new();
    let mut set = fixture.set();
    fixture.tgids.fail_after(0);
    assert_eq!(fixture.sync(&mut set), 1);
    assert_eq!(set.entries(), 0);
    fixture.tgids.heal();
    fixture.sync(&mut set);
    assert_eq!(set.entries(), 1);
}

#[test]
fn a_map_that_cannot_be_read_is_reconciled_against_the_own_writes() {
    let fixture = Fixture::new();
    let log = Arc::default();
    let mut tgids = Watched::new(&fixture.tgids, "tgid", &log);
    tgids.unreadable = true;
    let mut set = KernelSet::new(ProtectMaps {
        tgids: Some(tgids),
        images: None,
        fork_budget: None,
    });
    fixture.sync(&mut set);
    fs::remove_dir_all(fixture.tree.path("proc/100")).unwrap();
    fixture.sync(&mut set);
    assert_eq!(fixture.tgids.entries(), []);
}

#[test]
fn entries_over_the_size_of_the_map_are_left_to_the_check_at_kill_time() {
    let mut fixture = Fixture::new();
    // Room for more than the set takes, so only the cut limits it.
    fixture.tgids = FakeMap::new(4096);
    for pid in 1000..2024 {
        fixture.tree.process(pid, &fixture.daemon);
    }
    let mut set = fixture.set();
    set.allow_inheritance(&fixture.counts);
    assert_eq!(fixture.sync(&mut set), 1025);
    assert_eq!(set.entries(), MAX_ENTRIES);
    let written: Vec<u32> = fixture.tgids.entries().iter().map(|e| e.0).collect();
    let expected: Vec<u32> = [100].into_iter().chain(1000..2023).collect();
    assert_eq!(written, expected);
    assert_eq!(fixture.budget()[0], 0);
}

#[test]
fn many_copies_of_a_configured_path_leave_the_daemons_in_the_set() {
    let mut fixture = Fixture::new();
    let tool = fixture.tree.file("opt/tool", 0o755);
    for pid in 1000..2100 {
        fixture.tree.process(pid, &tool);
        fixture.tree.status(pid, 1000, 2);
    }
    fixture.tree.process(5000, &fixture.daemon);
    let settings = settings(&["agentd"], &[tool.to_str().unwrap()], true);
    fixture.core.roster = Roster::new(&settings, &fixture.core.host.exe_dirs);
    let mut set = fixture.set();
    set.allow_inheritance(&fixture.counts);
    assert_eq!(fixture.sync(&mut set), 1102);
    let entries = fixture.tgids.entries();
    assert_eq!(entries.len(), 2 + MAX_CONFIGURED);
    assert!(entries.contains(&(5000, start_of(5000))));
    assert!(fixture.budget()[0] > 0);
    // The image set walks only the kept matches.
    assert_eq!(set.verified.len(), entries.len());
}

#[test]
fn the_cut_keeps_daemons_then_units_then_root_before_other_users() {
    let found = |tgid, configured, unit: bool, root| Verified {
        tgid,
        start_ticks: 0,
        configured,
        unit: unit.then(|| "a.service".to_owned()),
        exe: "/x".into(),
        root,
        file: None,
    };
    let mut matches: Vec<Verified> = (10..20).map(|pid| found(pid, true, false, false)).collect();
    matches.extend([
        found(30, true, false, true),
        found(31, true, true, false),
        found(32, false, false, true),
    ]);
    let kept = |limit, configured| {
        let mut matches = matches.clone();
        keep_first(&mut matches, limit, configured);
        matches.iter().map(|p| p.tgid).collect::<Vec<_>>()
    };
    assert_eq!(kept(1024, 3), [32, 31, 30, 10, 11]);
    assert_eq!(kept(2, 3), [32, 31]);
}

#[test]
fn an_untrusted_path_is_remembered_until_it_is_fixed() {
    let fixture = Fixture::new();
    let mut set = fixture.set();
    crate::testing::mode(&fixture.daemon, 0o775);
    assert_eq!(fixture.sync(&mut set), 0);
    assert_eq!(set.untrusted.len(), 1);
    crate::testing::mode(&fixture.daemon, 0o755);
    assert_eq!(fixture.sync(&mut set), 1);
    assert!(set.untrusted.is_empty());
}

#[test]
fn reconcile_adds_changes_and_removes() {
    let map = |entries: &[(u32, u64)]| entries.iter().copied().collect::<BTreeMap<_, _>>();
    let have = map(&[(1, 10), (2, 20), (3, 30), (4, 99), (5, 100)]);
    let want = map(&[(1, 10), (2, 21), (6, 60)]);
    let (delete, put) = reconcile(&have, &want, 99);
    assert_eq!(delete, [3]);
    assert_eq!(put, map(&[(2, 21), (6, 60)]));
}

#[test]
fn the_budget_leaves_room_for_the_verified_entries() {
    for (entries, images, budget) in [
        (0, true, 768),
        (1, true, 767),
        (768, true, 0),
        (900, true, 0),
        (0, false, 0),
    ] {
        assert_eq!(
            inherit_budget(entries, images),
            budget,
            "{entries} {images}"
        );
    }
}

#[test]
fn an_image_swap_never_leaves_a_trusted_file_out() {
    let key = |ino| ProtectedImageKey {
        ino,
        ..ProtectedImageKey::default()
    };
    let value = |flags| ProtectedImage {
        flags,
        ..ProtectedImage::default()
    };
    let have: BTreeMap<_, _> = [(key(1), value(1)), (key(2), value(2))].into();
    let want: BTreeMap<_, _> = [(key(2), value(1)), (key(3), value(2))].into();
    let kernel = trace_maps().protect.images.map(drop);
    assert!(kernel.is_some());
    let log = Arc::new(Mutex::new(Vec::new()));
    let fake = FakeMap::new(8);
    for (key, value) in &have {
        fake.clone().boxed().insert(key, value).unwrap();
    }
    let mut map: BoxMap<_, _> = Watched::new(&fake, "image", &log);
    assert_eq!(apply_images(&mut map, &have, &want), None);
    assert_eq!(*log.lock().unwrap(), ["image", "image", "delete image"]);
    assert_eq!(fake.entries(), want.clone().into_iter().collect::<Vec<_>>());

    fake.fail_after(1);
    let failure = apply_images(&mut map, &want, &have).unwrap();
    assert_eq!(failure.lines().count(), 2, "{failure}");
}
