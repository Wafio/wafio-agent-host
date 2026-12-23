//! The last firewall state that was applied in full, on disk for the next start.

use std::{
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use rustix::{
    fs::{Mode, OFlags},
    io::Errno,
    process::geteuid,
};
use thiserror::Error;
use tracing::warn;

use crate::record::Record;

/// Far above what a bundle of the control plane can produce.
pub(crate) const MAX_RECORD: u64 = 64 << 20;
const TEMPORARY: &str = ".firewall-last-good.tmp";

/// The newer record of the two wins at a restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastGoodPaths {
    pub state: PathBuf,
    /// Survives a restart of the agent, not of the host. Used when `state` cannot be written.
    pub fallback: Option<PathBuf>,
}

pub struct LastGood {
    paths: LastGoodPaths,
}

#[derive(Debug, Error)]
pub enum LastGoodError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{path}: {reason}")]
    Invalid { path: PathBuf, reason: String },
}

impl LastGood {
    pub fn new(paths: LastGoodPaths) -> Self {
        Self { paths }
    }

    fn locations(&self) -> impl Iterator<Item = &Path> {
        std::iter::once(self.paths.state.as_path()).chain(self.paths.fallback.as_deref())
    }

    /// The newest usable record. A location that cannot be used is skipped, and reported only when no other one can.
    pub(crate) fn load(&self) -> Result<Option<(Record, PathBuf)>, Vec<LastGoodError>> {
        let mut best: Option<(Record, PathBuf)> = None;
        let mut errors = Vec::new();
        for path in self.locations() {
            match read(path) {
                Ok(Some(record)) => {
                    let newer = best
                        .as_ref()
                        .is_none_or(|(kept, _)| record.newer_than(kept));
                    if newer {
                        best = Some((record, path.to_owned()));
                    }
                }
                Ok(None) => {}
                Err(error) => errors.push(error),
            }
        }
        if best.is_none() && !errors.is_empty() {
            return Err(errors);
        }
        Ok(best)
    }

    /// Writes to `prefer`, or else to the first location that takes it. A failure is only logged: the state is in
    /// force either way.
    pub(crate) fn save(&self, record: &Record, prefer: Option<&Path>) {
        let data = match record.encode() {
            Ok(data) => data,
            Err(error) => {
                warn!("[ebpf-grpc] last good firewall policy not saved: {error}");
                return;
            }
        };
        let mut errors = Vec::new();
        for path in prefer.into_iter().chain(self.locations()) {
            match replace_file(path, |file| file.write_all(&data)) {
                Ok(()) => return,
                Err(source) => errors.push(io_error(path, source).to_string()),
            }
        }
        let errors = errors.join("\n");
        warn!("[ebpf-grpc] last good firewall policy not saved: {errors}");
    }

    /// Rewrites the saved record when `verified` differs from its endpoints.
    pub(crate) fn update_endpoints(&self, verified: &[SocketAddr]) {
        let Ok(Some((mut record, path))) = self.load() else {
            return;
        };
        if record.set_endpoints(verified) {
            self.save(&record, Some(&path));
        }
    }
}

/// `Ok(None)`: there is no file.
fn read(path: &Path) -> Result<Option<Record>, LastGoodError> {
    // No link is followed, and a pipe put there does not stall the start.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(file) => File::from(file),
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(None),
        Err(errno) => return Err(io_error(path, errno.into())),
    };
    let metadata = file.metadata().map_err(|error| io_error(path, error))?;
    let directory = private_directory(directory_of(path)).map_err(|error| io_error(path, error))?;
    // The agent writes this to the kernel as root: nobody else may have been able to write it.
    let own = metadata.uid() == geteuid().as_raw() && metadata.mode() & 0o022 == 0;
    if !metadata.is_file() || !own || !directory {
        return Err(invalid(
            path,
            "not trusted: it must be a file of the agent's user, and neither it nor its directory writable by others",
        ));
    }
    if metadata.len() > MAX_RECORD {
        return Err(invalid(path, "too large to be a saved firewall record"));
    }
    let mut text = Vec::new();
    file.take(MAX_RECORD)
        .read_to_end(&mut text)
        .map_err(|error| io_error(path, error))?;
    match Record::parse(&text) {
        Some(record) => Ok(Some(record)),
        None => Err(invalid(path, "not a saved firewall record")),
    }
}

/// Puts a new file at `path`. The one there stays as it is until the rename, so a crash or a full disk loses only the
/// new content.
pub(crate) fn replace_file(
    path: &Path,
    fill: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let directory = directory_of(path);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    if !private_directory(directory)? {
        // A record there would not be read back.
        let reason = "the directory is writable by other users";
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
    }
    let temporary = directory.join(TEMPORARY);
    // Left by a run that died while writing.
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let written = create(&temporary, fill).and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        // The first error is the one to report.
        let _ = fs::remove_file(&temporary);
    }
    written?;
    // The rename survives a power cut only once the directory is on disk.
    File::open(directory)?.sync_all()
}

fn create(path: &Path, fill: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    // The umask may have taken bits away.
    file.set_permissions(Permissions::from_mode(0o600))?;
    fill(&mut file)?;
    file.sync_all()
}

fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Whether only root or the agent's user can put a file into `directory`.
fn private_directory(directory: &Path) -> io::Result<bool> {
    let metadata = fs::metadata(directory)?;
    let owner = metadata.uid() == 0 || metadata.uid() == geteuid().as_raw();
    Ok(owner && metadata.mode() & 0o022 == 0)
}

fn io_error(path: &Path, source: io::Error) -> LastGoodError {
    LastGoodError::Io {
        path: path.to_owned(),
        source,
    }
}

fn invalid(path: &Path, reason: &str) -> LastGoodError {
    LastGoodError::Invalid {
        path: path.to_owned(),
        reason: reason.to_owned(),
    }
}
