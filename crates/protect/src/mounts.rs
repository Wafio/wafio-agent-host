//! What a mountinfo file says about the superblock behind each mount id.

use std::{collections::HashMap, path::Path};

use crate::procfs::{MOUNTINFO, head};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mount {
    /// `sb->s_dev` as BPF reads it. `st_dev` differs on btrfs, where it is that of the subvolume.
    pub device: u32,
    /// Of the superblock: a read-only bind of a writable filesystem does not make its files unwritable.
    pub read_only: bool,
}

pub(crate) type Mounts = HashMap<u64, Mount>;

pub(crate) fn read(path: &Path) -> Option<Mounts> {
    Some(parse(&String::from_utf8_lossy(
        &head(path, MOUNTINFO).ok()?,
    )))
}

/// Field 1 is the mount id, field 3 `major:minor`; the super options follow ` - `, the type and the source. The
/// kernel separates fields by single spaces and escapes the spaces inside them.
pub(crate) fn parse(mountinfo: &str) -> Mounts {
    mountinfo.lines().filter_map(parse_line).collect()
}

fn parse_line(line: &str) -> Option<(u64, Mount)> {
    let fields: Vec<&str> = line.split(' ').filter(|field| !field.is_empty()).collect();
    let id = fields.first()?.parse().ok()?;
    let (major, minor) = fields.get(2)?.split_once(':')?;
    let major = major.parse::<u32>().ok().filter(|major| *major < 1 << 12)?;
    let minor = minor.parse::<u32>().ok().filter(|minor| *minor < 1 << 20)?;
    let read_only = fields
        .iter()
        .position(|field| *field == "-")
        .and_then(|separator| fields.get(separator + 3))
        .is_some_and(|options| options.split(',').any(|option| option == "ro"));
    let device = major << 20 | minor;
    Some((id, Mount { device, read_only }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_superblock_of_each_mount() {
        let mounts = parse(
            "25 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro\n\
             26 25 7:0 / /snap/x ro,nodev shared:2 - squashfs /dev/loop0 ro\n\
             27 25 8:2 /srv /srv ro,relatime - ext4 /dev/sda2 rw\n\
             28 25 0:49 / /a\\040b rw - btrfs /dev/sdb rw,space_cache\n\
             29 25 4096:0 / /too-big-major rw - ext4 x ro\n\
             30 25 1:1048576 / /too-big-minor rw - ext4 x ro\n\
             31 25 noise / /bad rw - ext4 x ro\n\
             nonsense\n",
        );
        let mount = |device, read_only| Mount { device, read_only };
        assert_eq!(mounts.len(), 4);
        assert_eq!(mounts[&25], mount(8 << 20 | 2, false));
        assert_eq!(mounts[&26], mount(7 << 20, true));
        assert_eq!(mounts[&27], mount(8 << 20 | 2, false));
        assert_eq!(mounts[&28], mount(49, false));
    }
}
