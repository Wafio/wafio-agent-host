//! Starts the parts in order, waits for a signal, and stops them in reverse.

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use rustix::{
    fs::{FsWord, statfs},
    io::Errno,
    process::{Resource, Rlimit, getrlimit, setrlimit},
};

use crate::settings::Settings;

/// Runs the agent until it is asked to stop.
pub(crate) fn run(_settings: Settings) -> anyhow::Result<()> {
    anyhow::bail!("this build does not start the agent yet")
}

const DEFAULT_PIN_PATH: &str = "/sys/fs/bpf/wafio";
const BPF_FS_MAGIC: FsWord = 0xcafe_4a11;

/// Kernels before 5.11 charge BPF maps to this limit. Call before the first load.
#[expect(dead_code, reason = "the start of a run does not call it yet")]
fn raise_memlock_limit() {
    let unlimited = Rlimit {
        current: None,
        maximum: None,
    };
    if let Err(error) = setrlimit(Resource::Memlock, unlimited) {
        tracing::warn!("remove memlock rlimit: {error} (relying on LimitMEMLOCK)");
    }
}

/// The local API keeps idle clients up to its cap, and the unit file sets no `LimitNOFILE`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the start of a run does not call it yet")
)]
fn raise_file_limit() {
    let maximum = getrlimit(Resource::Nofile).maximum;
    let raised = Rlimit {
        current: maximum,
        maximum,
    };
    if let Err(error) = setrlimit(Resource::Nofile, raised) {
        tracing::warn!("raise the limit of open files: {error}");
    }
}

/// Only a BPF filesystem takes pins. A `--pin-path` elsewhere started the agent before, so it must not stop it now.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the start of a run does not call it yet")
)]
fn pin_dir(requested: PathBuf) -> PathBuf {
    if requested == Path::new(DEFAULT_PIN_PATH) || on_bpffs(&requested) {
        return requested;
    }
    tracing::warn!(
        "pin path {} is not on a BPF filesystem; using {DEFAULT_PIN_PATH}",
        requested.display()
    );
    DEFAULT_PIN_PATH.into()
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
