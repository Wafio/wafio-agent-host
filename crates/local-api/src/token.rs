//! The token of this run: made at start, published to a file, compared in constant time.

use std::{
    fmt,
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, fchown},
    path::Path,
};

use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};

use crate::TokenError;

const TOKEN_BYTES: usize = 32;
const OWNER_ONLY: u32 = 0o600;
const WITH_GROUP: u32 = 0o640;
/// The file of the jail-push token, beside the full one.
const JAIL_TOKEN: &str = "host-agent-jail.token";

/// 256 random bits as hex text. Compared in constant time.
#[derive(Clone)]
pub struct LocalToken(String);

impl LocalToken {
    /// Writes the token for root, and for `group` when one is given. When that fails the API still runs, closed to all.
    pub fn publish(path: &Path, group: Option<&str>) -> (Self, Result<(), TokenError>) {
        let write_failed = |source| TokenError::Write {
            path: path.to_owned(),
            source,
        };
        let token = match random_hex() {
            Ok(token) => token,
            // No randomness: an empty token matches no request.
            Err(source) => return (Self(String::new()), Err(write_failed(source))),
        };
        let group = group.map(str::trim).filter(|name| !name.is_empty());
        let written = write_file(path, &token, group.and_then(group_id));
        let result = match (written, group) {
            (Err(source), _) => Err(write_failed(source)),
            // The file is there for root all the same.
            (Ok(false), Some(name)) => Err(TokenError::Group(name.to_owned())),
            (Ok(_), _) => Ok(()),
        };
        (Self(token), result)
    }

    /// Writes a second token, which authorizes the jail push alone, beside the one at `token_path`, for `jail_group` or
    /// else the group of the full token. `None` without a group to read it, or when it could not be written.
    pub fn publish_jail(
        token_path: &Path,
        jail_group: Option<&str>,
        token_group: Option<&str>,
    ) -> Option<Self> {
        let groups = [jail_group, token_group].into_iter().flatten();
        let group = groups.map(str::trim).find(|name| !name.is_empty())?;
        let path = token_path.with_file_name(JAIL_TOKEN);
        let (token, written) = Self::publish(&path, Some(group));
        let path = path.display();
        if let Err(error @ TokenError::Write { .. }) = written {
            tracing::warn!("local API: jail-push token not written to {path}: {error}");
            return None;
        }
        tracing::info!("local API: jail-push token written to {path}");
        Some(token)
    }

    /// The token an API that could not make one holds, and tests.
    #[cfg(test)]
    pub(crate) fn fixed(token: &str) -> Self {
        Self(token.to_owned())
    }

    /// Whether an `Authorization` value carries this token. An empty token takes none.
    pub(crate) fn authorizes(&self, header: Option<&[u8]>) -> bool {
        const SCHEME: &[u8] = b"Bearer ";
        let Some((scheme, given)) = header.and_then(|value| value.split_at_checked(SCHEME.len()))
        else {
            return false;
        };
        !self.0.is_empty()
            && scheme.eq_ignore_ascii_case(SCHEME)
            && same(given.trim_ascii(), self.0.as_bytes())
    }
}

/// Keeps the token out of logs.
impl fmt::Debug for LocalToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalToken")
    }
}

/// Compares digests, so the time says neither how much of a guess was right nor how long the token is.
fn same(a: &[u8], b: &[u8]) -> bool {
    let a = digest::digest(&digest::SHA256, a);
    let b = digest::digest(&digest::SHA256, b);
    let pairs = a.as_ref().iter().zip(b.as_ref());
    let differing = pairs.fold(0, |all, (a, b)| all | (a ^ b));
    std::hint::black_box(differing) == 0
}

fn random_hex() -> io::Result<String> {
    let mut random = [0; TOKEN_BYTES];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| io::Error::other("no random bytes"))?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Puts the file in place in one step. `true` when `group` may read it.
fn write_file(path: &Path, token: &str, group: Option<u32>) -> io::Result<bool> {
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let dir = parent.unwrap_or(Path::new("."));
    DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    // Created only when nothing is there, so a link planted in the directory is never written through.
    let temporary = dir.join(format!(".host-agent.token.{}", random_hex()?));
    let written = fill(&temporary, token, group).and_then(|readable| {
        fs::rename(&temporary, path)?;
        Ok(readable)
    });
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

fn fill(path: &Path, token: &str, group: Option<u32>) -> io::Result<bool> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(OWNER_ONLY);
    let mut file = options.open(path)?;
    // Without the right to change the group the file stays with its owner alone.
    let readable = group.is_some_and(|id| {
        fchown(&file, None, Some(id))
            .inspect_err(|error| tracing::warn!("local API: give the token to group {id}: {error}"))
            .is_ok()
    });
    let mode = if readable { WITH_GROUP } else { OWNER_ONLY };
    file.set_permissions(Permissions::from_mode(mode))?;
    writeln!(file, "{token}")?;
    file.sync_all()?;
    Ok(readable)
}

/// From `/etc/group`: the static binary has no name service to ask.
fn group_id(name: &str) -> Option<u32> {
    let groups = fs::read_to_string("/etc/group").ok()?;
    groups.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next() != Some(name) {
            return None;
        }
        fields.nth(1)?.parse().ok()
    })
}
