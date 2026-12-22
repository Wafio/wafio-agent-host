//! One entry of the kernel's image set: the key the kernel reads for a file, and when an exec of it keeps the
//! protection.

use std::os::fd::BorrowedFd;

use rustix::{
    fs::{AtFlags, FileType, StatxFlags, statx},
    io::Errno,
};
use wafio_host_bpf::abi::{
    PROTECT_ANY, PROTECT_KEEP_ON_SETUID, PROTECT_ROOT, PROTECT_UNIT, ProtectedImage,
    ProtectedImageKey,
};

use crate::{defaults::USER_SWITCH_NAMES, host::Host, mounts::Mounts, trust::Trust};

/// The kernel cuts a longer cgroup name to one byte less than the buffer, so a stored name this long at most never
/// equals a cut one.
const MAX_UNIT_BYTES: usize = 46;

/// For a protected name found in a system directory: the entry survives an exec for root.
pub(crate) fn of_name(name: &str) -> ProtectedImage {
    let mut flags = PROTECT_ROOT;
    if USER_SWITCH_NAMES.contains(&name) {
        flags |= PROTECT_KEEP_ON_SETUID;
    }
    flagged(flags)
}

/// For a configured path, which needs no root.
pub(crate) fn of_path() -> ProtectedImage {
    flagged(PROTECT_ANY)
}

/// For a file that counts only inside a unit. `None` for a name the kernel could not compare exactly.
pub(crate) fn of_unit(unit: &str) -> Option<ProtectedImage> {
    if unit.is_empty() || unit.len() > MAX_UNIT_BYTES || unit.contains('\0') {
        return None;
    }
    let mut image = flagged(PROTECT_UNIT);
    image.unit[..unit.len()].copy_from_slice(unit.as_bytes());
    Some(image)
}

fn flagged(flags: u64) -> ProtectedImage {
    ProtectedImage {
        flags,
        ..ProtectedImage::default()
    }
}

/// What two sources know about one file: it keeps the entry when either says so. Two different units leave
/// neither.
pub(crate) fn merge(one: ProtectedImage, other: ProtectedImage) -> ProtectedImage {
    if one.flags == 0 {
        return other;
    }
    if other.flags == 0 {
        return one;
    }
    let flags = one.flags | other.flags;
    if flags & PROTECT_ANY != 0 {
        return of_path();
    }
    let mut merged = flagged(flags);
    if one.flags & PROTECT_UNIT == 0 {
        merged.unit = other.unit;
    } else if other.flags & PROTECT_UNIT == 0 || one.unit == other.unit {
        merged.unit = one.unit;
    } else {
        merged.flags &= !PROTECT_UNIT;
    }
    merged
}

/// The entry came from a protected name searched in the system directories: no link is allowed in its directory.
pub(crate) fn from_name_search(image: &ProtectedImage) -> bool {
    image.flags & !PROTECT_KEEP_ON_SETUID == PROTECT_ROOT
}

/// What `statx` must say about an image.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ImageStat {
    pub mask: StatxFlags,
    pub mode: u32,
    pub uid: u32,
    pub inode: u64,
    pub mount_id: u64,
}

/// `STATX_MNT_ID` needs Linux 5.8.
pub(crate) const IMAGE_FIELDS: StatxFlags = StatxFlags::TYPE
    .union(StatxFlags::MODE)
    .union(StatxFlags::UID)
    .union(StatxFlags::INO)
    .union(StatxFlags::MNT_ID);

/// The key of a regular file that only root can write. A filesystem without generations is trusted only when it is
/// read-only, where no file can be replaced under the key; the kernel then reads 0 for it too.
pub(crate) fn key(
    trust: &Trust,
    stat: ImageStat,
    generation: Option<u32>,
    mounts: &Mounts,
) -> Option<ProtectedImageKey> {
    let regular = FileType::from_raw_mode(stat.mode) == FileType::RegularFile;
    if !stat.mask.contains(IMAGE_FIELDS) || !regular || !trust.owner_mode(stat.uid, stat.mode) {
        return None;
    }
    let mount = mounts.get(&stat.mount_id)?;
    let generation = match generation {
        Some(generation) => generation,
        None if mount.read_only => 0,
        None => return None,
    };
    Some(ProtectedImageKey {
        ino: stat.inode,
        dev: mount.device,
        r#gen: generation,
    })
}

/// The key of an open file, read through its descriptor alone so that it cannot mix two files. `mounts` are those
/// of the namespace the file was found in.
pub(crate) fn key_of_file(
    host: &Host,
    file: BorrowedFd<'_>,
    mounts: &Mounts,
) -> Option<ProtectedImageKey> {
    let st = statx(file, "", AtFlags::EMPTY_PATH, IMAGE_FIELDS).ok()?;
    let generation = match (host.generation)(file) {
        Ok(generation) => Some(generation),
        Err(Errno::NOTTY) => None,
        Err(_) => return None,
    };
    let stat = ImageStat {
        mask: StatxFlags::from_bits_retain(st.stx_mask),
        mode: st.stx_mode.into(),
        uid: st.stx_uid,
        inode: st.stx_ino,
        mount_id: st.stx_mnt_id,
    };
    key(&host.trust, stat, generation, mounts)
}

#[cfg(test)]
mod tests;
