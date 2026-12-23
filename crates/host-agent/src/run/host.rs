//! What a run asks of the host before the first load: its limits, a pin directory and the sizes of the maps.

use std::{
    path::{Path, PathBuf},
    thread,
};

use rustix::{
    fs::{FsWord, statfs},
    io::Errno,
    process::{Resource, Rlimit, getrlimit, setrlimit},
};
use wafio_host_bpf::{HostMemory, MapScale, MapSizes, SizingError, possible_cpus};
use wafio_host_brand::BPF_PIN_DIR;

const BPF_FS_MAGIC: FsWord = 0xcafe_4a11;

/// Kernels before 5.11 charge BPF maps to this limit. Call before the first load.
pub(super) fn raise_memlock_limit() {
    let unlimited = Rlimit {
        current: None,
        maximum: None,
    };
    if let Err(error) = setrlimit(Resource::Memlock, unlimited) {
        tracing::warn!(
            "[wafio-host-agent] WARN: remove memlock rlimit: {error} (relying on LimitMEMLOCK)"
        );
    }
}

/// The local API keeps idle clients up to its cap, and the unit file sets no `LimitNOFILE`.
pub(super) fn raise_file_limit() {
    let maximum = getrlimit(Resource::Nofile).maximum;
    let raised = Rlimit {
        current: maximum,
        maximum,
    };
    if let Err(error) = setrlimit(Resource::Nofile, raised) {
        tracing::warn!("[wafio-host-agent] WARN: raise the limit of open files: {error}");
    }
}

/// Resolved once, so both programs go by the same reading of the host's memory.
pub(super) fn map_sizes(scale: MapScale) -> Result<MapSizes, SizingError> {
    let cpus = possible_cpus().unwrap_or_else(|_| {
        thread::available_parallelism()
            .ok()
            .and_then(|cpus| u32::try_from(cpus.get()).ok())
            .unwrap_or(1)
    });
    let sizes = MapSizes::resolve(scale, HostMemory::read(Path::new("/")), cpus)?;
    if let Some(warning) = &sizes.warning {
        tracing::warn!("WARN: {warning}");
    }
    tracing::info!("{}", sizes.log_line());
    Ok(sizes)
}

/// Only a BPF filesystem takes pins. A `--pin-path` elsewhere started the agent before, so it must not stop it now.
pub(super) fn pin_dir(requested: PathBuf) -> PathBuf {
    if requested == Path::new(BPF_PIN_DIR) || on_bpffs(&requested) {
        return requested;
    }
    tracing::warn!(
        "pin path {} is not on a BPF filesystem; using {BPF_PIN_DIR}",
        requested.display()
    );
    BPF_PIN_DIR.into()
}

/// The directory may not exist yet: the load makes it on the filesystem of its nearest parent.
fn on_bpffs(path: &Path) -> bool {
    path.ancestors()
        .map(|dir| {
            // The parent of a relative path of one part.
            let dir = if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            };
            statfs(dir)
        })
        .find(|found| !matches!(found, Err(Errno::NOENT)))
        .is_some_and(|found| found.is_ok_and(|filesystem| filesystem.f_type == BPF_FS_MAGIC))
}

#[cfg(test)]
mod tests;
