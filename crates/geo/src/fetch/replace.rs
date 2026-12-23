//! Puts a download in the place of the file in use, by rename.

use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process,
};

use super::{
    FetchError,
    archive::{self, Download, UnpackError},
};

/// Far above any country or city database.
const MAX_UNPACKED: u64 = 512 << 20;

/// What the unpacked file must pass before it takes the place of the one in use.
pub(super) type Check = fn(&Path) -> Result<(), String>;

/// Unpacks into a new file beside `path` and renames it over `path` once the download proved whole, is on disk and passed
/// `check`. Every failure leaves the file in use as it was.
pub(super) fn replace(path: &Path, download: &Download, check: Check) -> Result<u64, FetchError> {
    let failed = |source| FetchError::Write {
        path: path.to_owned(),
        source,
    };
    let staged = staged_name(path);
    // A killed download leaves its file behind, under a name a later run in a container has again. Removing a link does
    // not follow it.
    let _ = fs::remove_file(&staged);
    // `create_new` refuses a name planted since. A new file gets the usual mode, so the agent service can read the
    // database.
    let mut file = File::create_new(&staged).map_err(failed)?;
    write(&mut file, path, download)
        .and_then(|written| {
            check(&staged).map_err(FetchError::Content)?;
            fs::rename(&staged, path).map_err(failed)?;
            Ok(written)
        })
        .inspect_err(|_| {
            // The error that matters is the one that brought us here.
            let _ = fs::remove_file(&staged);
        })
}

/// The process id keeps two downloads that run at once out of each other's file.
pub(super) fn staged_name(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.tmp", process::id()));
    name.into()
}

fn write(file: &mut File, path: &Path, download: &Download) -> Result<u64, FetchError> {
    let failed = |source| FetchError::Write {
        path: path.to_owned(),
        source,
    };
    let written = archive::unpack(download, MAX_UNPACKED, file).map_err(|error| match error {
        UnpackError::Content(reason) => FetchError::Content(reason),
        UnpackError::Write(source) => failed(source),
    })?;
    if written == 0 {
        return Err(FetchError::Content("the database is empty".into()));
    }
    // A full disk can report itself only here.
    file.sync_all().map_err(failed)?;
    Ok(written)
}
