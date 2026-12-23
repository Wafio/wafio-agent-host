//! The set the callers hold: asked before a kill, and mirrored into the kernel.

use std::{
    collections::BTreeSet,
    fs::read_link,
    io,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, atomic::Ordering},
};

use tracing::{info, warn};
use wafio_host_bpf::ProtectMaps;

use crate::{
    Background, Glance, ProcessRef, ProtectSettings, Protection, SelfCheck, StartError,
    background::unavailable,
    cgroup::unit_check_available,
    exe_link::ExeLink,
    host::Host,
    identity,
    kernel_set::{Core, Counts, KernelSet},
    leads::Leads,
    roster::{Roster, risky_warning},
    scan::scan,
    seen::Seen,
    watch::Watch,
};

/// Clones share the set.
#[derive(Clone)]
pub struct ProtectedSet {
    inner: Arc<Inner>,
}

struct Inner {
    core: Core,
    /// Replaced as a whole, so a check at kill time never waits for a scan.
    leads: RwLock<Arc<Leads>>,
    seen: Seen,
    kernel: Mutex<KernelSet>,
    counts: Counts,
    kernel_set: bool,
    images: bool,
}

impl ProtectedSet {
    /// Fills the kernel set before it returns, then keeps it current on the tokio runtime of the caller.
    pub fn start(
        settings: ProtectSettings,
        maps: ProtectMaps,
        agent_pid: u32,
    ) -> Result<(Self, Background), StartError> {
        let set = Self::new(Host::linux(), &settings, maps, agent_pid);
        set.prime();
        let background = Background::spawn(set.clone());
        Ok((set, background))
    }

    pub(crate) fn new(
        host: Host,
        settings: &ProtectSettings,
        maps: ProtectMaps,
        agent_pid: u32,
    ) -> Self {
        let roster = Roster::new(settings, &host.exe_dirs);
        Self::with_roster(host, roster, maps, agent_pid)
    }

    pub(crate) fn with_roster(
        host: Host,
        roster: Roster,
        maps: ProtectMaps,
        agent_pid: u32,
    ) -> Self {
        let kernel_set = maps.tgids.is_some();
        let images = maps.images.is_some();
        Self {
            inner: Arc::new(Inner {
                core: Core {
                    host,
                    roster,
                    agent_pid,
                },
                leads: RwLock::default(),
                seen: Seen::default(),
                kernel: Mutex::new(KernelSet::new(maps)),
                counts: Counts::default(),
                kernel_set,
                images,
            }),
        }
    }

    /// Logs what is protected and marks the processes that already run, so their first events after the programs
    /// attach are verified ones.
    fn prime(&self) {
        let roster = &self.inner.core.roster;
        info!("[trace] protected-process set: {}", roster.summary());
        for path in roster.unbound_paths() {
            warn!(
                "[trace] WARNING protected executable {} has no unit: every user who can run it is exempt from Kill \
                 enforcement",
                Path::new(path).display()
            );
        }
        // The walk names a risky target of a configured link.
        if let Some(warning) = risky_warning(&roster.risky(&self.refresh_leads())) {
            warn!("[trace] {warning}");
        }
        if !self.inner.images {
            warn!(
                "[trace] trace object has no trace_protected_images: the kernel keeps no protected entry across exec \
                 and children of protected processes are not inherited"
            );
        }
        if self.inner.kernel_set
            && let Err(error) = self.sync()
        {
            warn!(
                "[trace] protected-process scan before attach failed: {error} (the scan after attach still runs)"
            );
        }
    }

    /// The part of [`Self::protects`] that never waits for the process or for a file system, for the thread that reads
    /// the events.
    pub fn glance(&self, process: ProcessRef<'_>) -> Glance {
        if let Some(reason) = self.never_killed(process.pid) {
            return Glance::Protected(Protection { reason });
        }
        let Core { host, roster, .. } = &self.inner.core;
        let (mut identity, _) = identity::glance(host, roster, &self.leads(), process.pid);
        if let Some(exe) = &identity.exe
            && roster.is_candidate(&ExeLink::parse(exe).path)
        {
            return Glance::Candidate;
        }
        if identity.comm.is_empty() {
            identity.comm = process.comm.into();
        }
        roster
            .judge(&identity)
            .map_or(Glance::Unprotected, |reason| {
                Glance::Protected(Protection { reason })
            })
    }

    /// Reads /proc anew, because the set may be seconds old, and compares with the last walk of the configured paths.
    /// It can wait for the process or for a file system.
    pub fn protects(&self, process: ProcessRef<'_>) -> Option<Protection> {
        let core = &self.inner.core;
        let reason = self.never_killed(process.pid).or_else(|| {
            let leads = self.leads();
            let mut identity = identity::read(&core.host, &core.roster, &leads, process.pid);
            if identity.comm.is_empty() {
                identity.comm = process.comm.into();
            }
            core.roster.judge(&identity)
        })?;
        Some(Protection { reason })
    }

    /// Init and the agent, and with them the broadcast and process group targets of kill(2).
    fn never_killed(&self, pid: u32) -> Option<String> {
        if pid <= 1 {
            Some(format!("pid {pid}"))
        } else {
            (pid == self.inner.core.agent_pid).then(|| "the agent itself".to_owned())
        }
    }

    /// Walks the configured paths again, before a check that must see a link changed just now. It can wait for a file
    /// system.
    pub fn refresh_paths(&self) {
        self.refresh_leads();
    }

    /// Syncs the kernel set and reports what is covered. Waits for a scan of /proc, so not for an async task.
    pub fn self_check(&self) -> SelfCheck {
        let core = &self.inner.core;
        let leads = self.refresh_leads();
        let mut check = SelfCheck {
            kernel_set: self.inner.kernel_set,
            risky: core.roster.risky(&leads),
            proc_denied: proc_denied(&core.host),
            ..SelfCheck::default()
        };
        if !unit_check_available(&core.host.proc_root) {
            let units = core.roster.units.keys();
            check.unit_unavailable = units
                .map(|path| path.to_string_lossy().into_owned())
                .collect();
        }
        let (matched, untrusted) = if self.inner.kernel_set {
            let mut kernel = self.kernel();
            let matched = kernel.sync(core, &leads, &self.inner.counts);
            check.kernel_entries = kernel.entries();
            if self.inner.images {
                info!(
                    "[trace] protected-process images: {} trusted files known to the kernel",
                    kernel.image_count()
                );
            }
            (matched, kernel.untrusted.clone())
        } else {
            match scan(&core.host, &core.roster, &leads, core.agent_pid) {
                Ok(scan) => (Ok(scan.found.len()), scan.untrusted),
                Err(error) => (Err(error), BTreeSet::new()),
            }
        };
        match matched {
            Ok(matched) => check.matched = matched,
            Err(error) => check.scan_error = Some(error.to_string()),
        }
        check.untrusted = untrusted
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        check
    }

    /// Lets forked children of a protected process inherit its entry. Only when the exec and exit programs run:
    /// without them a child would keep the entry through any exec. Waits for a running scan.
    pub fn allow_inheritance(&self) {
        self.kernel().allow_inheritance(&self.inner.counts);
    }

    /// Processes in the kernel set.
    pub fn kernel_entries(&self) -> usize {
        self.inner.counts.entries.load(Ordering::Relaxed)
    }

    /// Children the kernel did not add since the object was loaded; the next scan adds them.
    pub fn refused_forks(&self) -> u64 {
        self.inner.counts.refused.load(Ordering::Relaxed)
    }

    pub fn has_kernel_set(&self) -> bool {
        self.inner.kernel_set
    }

    fn refresh_leads(&self) -> Arc<Leads> {
        let mut leads = Leads::walk(&self.inner.core.host, &self.inner.core.roster);
        leads.seen = self.inner.seen.clone();
        let leads = Arc::new(leads);
        *self
            .inner
            .leads
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::clone(&leads);
        leads
    }

    fn leads(&self) -> Arc<Leads> {
        let leads = self
            .inner
            .leads
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&leads)
    }

    fn kernel(&self) -> MutexGuard<'_, KernelSet> {
        self.inner
            .kernel
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn sync(&self) -> io::Result<usize> {
        let leads = self.refresh_leads();
        self.kernel()
            .sync(&self.inner.core, &leads, &self.inner.counts)
    }

    /// Only the image set needs the watch.
    pub(crate) fn watch(&self) -> Option<Watch> {
        let core = &self.inner.core;
        if !self.inner.images {
            return None;
        }
        Watch::open(&core.host, &core.roster, &self.leads())
            .inspect_err(unavailable)
            .ok()
    }

    /// The periodic refresh. Directories are watched first, so a file that appears in one is seen by the scan that
    /// follows or by the watch after it.
    pub(crate) fn refresh_on_tick(&self, watch: Option<&mut Watch>) {
        if let Some(watch) = watch {
            watch.rearm(&self.inner.core.host, &self.leads());
        }
        if let Err(error) = self.sync() {
            warn!("[trace] protected-process scan failed: {error}");
        }
    }

    /// After a change of a file: the image set alone. The paths are walked first, so that the directory a
    /// retargeted link leads to is watched.
    pub(crate) fn refresh_on_change(&self, watch: Option<&mut Watch>) {
        let leads = self.refresh_leads();
        if let Some(watch) = watch {
            watch.rearm(&self.inner.core.host, &leads);
        }
        self.kernel().sync_images(&self.inner.core);
    }
}

/// A root agent with a bounded capability set cannot read the links of processes that hold more than it, unless it
/// has CAP_SYS_PTRACE. Init holds everything, so its link is the probe.
fn proc_denied(host: &Host) -> bool {
    read_link(host.pid_dir(1).join("exe"))
        .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<ProtectedSet>();
};

#[cfg(test)]
mod tests;
