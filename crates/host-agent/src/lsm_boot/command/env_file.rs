//! One `KEY=value` of an environment file that systemd reads. The rest of the file is not touched.

use std::{
    ffi::OsString,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write as _},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// The name and the raw value of a line that sets something.
fn assignment(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    let line = line.strip_prefix("export ").unwrap_or(line);
    let (name, value) = line.split_once('=')?;
    Some((name.trim(), value))
}

/// Empty when the file or the key is absent. The last line that sets it wins.
pub(super) fn get(path: &Path, key: &str) -> io::Result<String> {
    let data = match fs::read(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        data => data?,
    };
    let value = String::from_utf8_lossy(&data)
        .lines()
        .rev()
        .filter_map(assignment)
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value.trim().trim_matches(['"', '\'']).to_owned());
    Ok(value.unwrap_or_default())
}

/// Replaces every line that sets `key` by one, or appends it, and keeps the mode. A new file is for root only.
pub(super) fn set(path: &Path, key: &str, value: &str) -> io::Result<()> {
    let (data, mode) = match fs::read(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => (Vec::new(), 0o600),
        data => (data?, fs::metadata(path)?.permissions().mode() & 0o777),
    };
    let end = data.iter().rposition(|&byte| byte != b'\n');
    let data = &data[..end.map_or(0, |last| last + 1)];
    let entry = format!("{key}={value}").into_bytes();
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut done = false;
    for line in data.split(|&byte| byte == b'\n') {
        let sets_key =
            assignment(&String::from_utf8_lossy(line)).is_some_and(|(name, _)| name == key);
        if sets_key && done {
            continue;
        }
        let line = if sets_key { &entry[..] } else { line };
        done |= sets_key;
        // Blank lines at the top go.
        if !line.is_empty() || !lines.is_empty() {
            lines.push(line);
        }
    }
    if !done {
        lines.push(&entry);
    }
    let mut text = lines.join(&b'\n');
    text.push(b'\n');

    if let Some(directory) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(directory)?;
    }
    let mut temporary = OsString::from(path);
    temporary.push(".tmp");
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&temporary)?
        .write_all(&text)?;
    fs::rename(&temporary, path)
}
