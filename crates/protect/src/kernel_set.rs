//! Keeps the kernel's set of protected process ids equal to the last scan.
//!
//! The kernel adds children at fork and drops entries at exec, exit and setuid by itself; a scan verifies what it
//! inherited and removes the rest.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

use rustix::time::{ClockId, clock_gettime};
use tracing::{info, warn};
use wafio_host_bpf::{
    BoxMap, Map, MapError, ProtectMaps,
    abi::{
        FORK_BUDGET_LEFT, FORK_BUDGET_LIMIT, FORK_BUDGET_REFUSED, ProtectedImage, ProtectedImageKey,
    },
};

use crate::{
    host::Host,
    images::kernel_images,
    leads::Leads,
    roster::Roster,
    scan::{Scan, Verified, keep_first, scan, still_runs},
    self_check::untrusted_hint,
    start_ticks,
};

/// `max_entries` of the kernel's set; more matches are left to the check at kill time.
pub(crate) const MAX_ENTRIES: usize = 1024;
/// The kernel stops inheriting before the set holds this many, so the verified inserts always fit.
pub(crate) const MAX_INHERITED_FILL: usize = MAX_ENTRIES * 3 / 4;
/// The most entries configured paths without a unit take, which leaves room for forked children.
pub(crate) const MAX_CONFIGURED: usize = MAX_ENTRIES / 2;

/// What the scans need besides the kernel maps.
pub(crate) struct Core {
    pub host: Host,
    pub roster: Roster,
    pub agent_pid: u32,
}

/// Readable without waiting for a sync.
#[derive(Default)]
pub(crate) struct Counts {
    pub entries: AtomicUsize,
    pub refused: AtomicU64,
}

pub(crate) struct KernelSet {
    maps: ProtectMaps,
    /// The entries after the last sync, used when the map cannot be read back.
    written: BTreeMap<u32, u64>,
    images: BTreeMap<ProtectedImageKey, ProtectedImage>,
    verified: Vec<Verified>,
    pub untrusted: BTreeSet<OsString>,
    inherit: bool,
    overflow_logged: bool,
    images_failure: Option<String>,
}

impl KernelSet {
    pub fn new(maps: ProtectMaps) -> Self {
        Self {
            maps,
            written: BTreeMap::new(),
            images: BTreeMap::new(),
            verified: Vec::new(),
            untrusted: BTreeSet::new(),
            inherit: false,
            overflow_logged: false,
            images_failure: None,
        }
    }

    pub fn entries(&self) -> usize {
        self.written.len()
    }

    pub fn image_count(&self) -> usize {
        self.images.len()
    }

    /// Scans /proc, writes images and then process ids, and refills the fork budget. Returns how many processes
    /// matched.
    pub fn sync(&mut self, core: &Core, leads: &Leads, counts: &Counts) -> io::Result<usize> {
        // Before the scan: an entry the kernel inherits for a process that starts later may be missing from it.
        let scan_started = boot_ticks();
        let Scan {
            mut found,
            untrusted,
        } = scan(&core.host, &core.roster, leads, core.agent_pid)?;
        self.note_untrusted(untrusted);
        let matched = found.len();
        keep_first(&mut found, MAX_ENTRIES, MAX_CONFIGURED);
        self.verified = found;
        // Images first: an entry written below must not meet an exec whose image the kernel does not know yet.
        self.sync_images(core);
        if matched > self.verified.len() && !self.overflow_logged {
            self.overflow_logged = true;
            warn!(
                "[trace] protected-process set has {matched} entries, kernel map holds {MAX_ENTRIES} and at most \
                 {MAX_CONFIGURED} from configured paths; extra entries rely on the userspace guard"
            );
        }
        self.sync_entries(&core.host, scan_started);
        counts.entries.store(self.written.len(), Ordering::Relaxed);
        self.write_budget(counts);
        Ok(matched)
    }

    /// Adds before it deletes, so a trusted image is never missing while the set is swapped.
    pub fn sync_images(&mut self, core: &Core) {
        let Some(map) = &mut self.maps.images else {
            return;
        };
        let want = kernel_images(&core.host, &core.roster, &self.verified);
        let have = entries_of(map.as_ref()).unwrap_or_else(|error| {
            warn!(
                "[trace] protected-process image map read: {error}; reconciling against own writes"
            );
            std::mem::take(&mut self.images)
        });
        let failure = apply_images(map, &have, &want);
        // Once per distinct failure: the refresh repeats it every few seconds.
        if let Some(failure) = &failure
            && self.images_failure.as_ref() != Some(failure)
        {
            warn!("[trace] protected-process image map update: {failure}");
        }
        self.images_failure = failure;
        self.images = want;
    }

    /// Reconciles with the map itself, not with the own writes: the kernel changes it between two scans.
    fn sync_entries(&mut self, host: &Host, scan_started: u64) {
        let Some(map) = &mut self.maps.tgids else {
            return;
        };
        let mut have = entries_of(map.as_ref()).unwrap_or_else(|error| {
            warn!("[trace] protected-process map read: {error}; reconciling against own writes");
            self.written.clone()
        });
        let listed: BTreeMap<u32, &Verified> = self
            .verified
            .iter()
            .map(|process| (process.tgid, process))
            .collect();
        let want = listed
            .iter()
            .map(|(&tgid, process)| (tgid, process.start_ticks))
            .collect();
        let (delete, put) = reconcile(&have, &want, scan_started);
        // Deletes first, so the map never goes over its size during the swap.
        for tgid in delete {
            match map.remove(&tgid) {
                Ok(_) => _ = have.remove(&tgid),
                Err(error) => warn!("[trace] protected-process map delete {tgid}: {error}"),
            }
        }
        for (tgid, ticks) in put {
            if let Err(error) = map.insert(&tgid, &ticks) {
                warn!("[trace] protected-process map update {tgid}: {error}");
                continue;
            }
            // The exec, exit and setuid programs see only an entry that exists. A process that changed after the
            // scan met none, and the write put its entry back: look again now.
            if !listed
                .get(&tgid)
                .is_some_and(|process| still_runs(host, process))
            {
                match map.remove(&tgid) {
                    Ok(_) => {
                        have.remove(&tgid);
                        continue;
                    }
                    Err(error) => warn!("[trace] protected-process map delete {tgid}: {error}"),
                }
            }
            have.insert(tgid, ticks);
        }
        self.written = have;
    }

    /// A path made writable again after a fix is logged again.
    fn note_untrusted(&mut self, untrusted: BTreeSet<OsString>) {
        for path in untrusted.difference(&self.untrusted) {
            let path = path.to_string_lossy();
            warn!(
                "[trace] {path} can be written by an account other than root, so the protected process that runs \
                 from it is not protected: {}",
                untrusted_hint(&path)
            );
        }
        self.untrusted = untrusted;
    }

    pub fn allow_inheritance(&mut self, counts: &Counts) {
        self.inherit = true;
        self.write_budget(counts);
    }

    /// The limit goes first: the kernel gives units back up to it, so a lower budget never meets a higher limit. A
    /// map of two slots has no limit.
    fn write_budget(&mut self, counts: &Counts) {
        let Some(map) = &mut self.maps.fork_budget else {
            return;
        };
        let entries = self.written.len();
        // Without images an inherited entry would follow whatever the child runs.
        let budget = inherit_budget(entries, self.inherit && self.maps.images.is_some());
        for slot in [FORK_BUDGET_LIMIT, FORK_BUDGET_LEFT] {
            if slot < map.capacity()
                && let Err(error) = map.insert(&slot, &budget)
            {
                warn!("[trace] protected-process fork budget update (slot {slot}): {error}");
            }
        }
        let Ok(Some(refused)) = map.get(&FORK_BUDGET_REFUSED) else {
            return;
        };
        let Ok(refused) = u64::try_from(refused) else {
            return;
        };
        if refused > counts.refused.swap(refused, Ordering::Relaxed) {
            info!(
                "[trace] protected-process map: {refused} fork inheritances refused since start (map \
                 {entries}/{MAX_ENTRIES}, next budget {budget}); those children are protected from the next refresh"
            );
        }
    }
}

fn entries_of<K: Ord + Copy, V: Copy>(map: &dyn Map<K, V>) -> Result<BTreeMap<K, V>, MapError> {
    let mut entries = BTreeMap::new();
    map.for_each(&mut |key, value| {
        entries.insert(*key, *value);
    })?;
    Ok(entries)
}

/// The map changes of one scan. `have` includes what the kernel added for children of protected processes. An
/// entry the scan did not confirm stays only when its process started at or after the scan: it may have been forked
/// after its directory was read, and the next scan decides.
pub(crate) fn reconcile(
    have: &BTreeMap<u32, u64>,
    want: &BTreeMap<u32, u64>,
    scan_started: u64,
) -> (Vec<u32>, BTreeMap<u32, u64>) {
    let delete = have
        .iter()
        .filter(|&(tgid, &ticks)| !want.contains_key(tgid) && ticks < scan_started)
        .map(|(&tgid, _)| tgid)
        .collect();
    let put = want
        .iter()
        .filter(|&(tgid, ticks)| have.get(tgid) != Some(ticks))
        .map(|(&tgid, &ticks)| (tgid, ticks))
        .collect();
    (delete, put)
}

/// How many fork inserts the kernel may make until the next scan; 0 when the kernel cannot keep an entry across
/// exec by image.
pub(crate) fn inherit_budget(entries: usize, keeps_across_exec: bool) -> i64 {
    if !keeps_across_exec {
        return 0;
    }
    i64::try_from(MAX_INHERITED_FILL.saturating_sub(entries)).unwrap_or(0)
}

/// Writes every missing or changed image, then deletes the stale ones. A failure does not stop the work.
fn apply_images(
    map: &mut BoxMap<ProtectedImageKey, ProtectedImage>,
    have: &BTreeMap<ProtectedImageKey, ProtectedImage>,
    want: &BTreeMap<ProtectedImageKey, ProtectedImage>,
) -> Option<String> {
    let mut failures = Vec::new();
    for (key, value) in want {
        if have.get(key) != Some(value)
            && let Err(error) = map.insert(key, value)
        {
            failures.push(error.to_string());
        }
    }
    for key in have.keys().filter(|key| !want.contains_key(key)) {
        if let Err(error) = map.remove(key) {
            failures.push(error.to_string());
        }
    }
    (!failures.is_empty()).then(|| failures.join("\n"))
}

/// The time since boot in the ticks of the map values. On a clock that reads nonsense nothing is kept by it.
fn boot_ticks() -> u64 {
    let now = clock_gettime(ClockId::Boottime);
    let nanos = u64::try_from(now.tv_sec)
        .ok()
        .zip(u64::try_from(now.tv_nsec).ok())
        .map(|(seconds, nanos)| seconds.saturating_mul(1_000_000_000).saturating_add(nanos));
    nanos.map_or(u64::MAX, start_ticks)
}

#[cfg(test)]
mod tests;
