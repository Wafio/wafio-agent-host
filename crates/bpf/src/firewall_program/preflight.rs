//! What a start would fail on, checked without loading anything.

use std::{fs, io, os::unix::fs::DirBuilderExt, path::Path};

use rustix::{
    fs::{FsWord, statfs},
    io::Errno,
};

use super::{interface_index, xdp};

const BTF: &str = "/sys/kernel/btf/vmlinux";
const BPF_FS_MAGIC: FsWord = 0xcafe_4a11;

pub(super) fn check(
    xdp_object: &Path,
    tc_object: &Path,
    interface: &str,
    pin_dir: &Path,
) -> Result<(), String> {
    let index = interface_index(interface)
        .map_err(|_| format!("interface {interface:?}: Link not found"))?;
    for path in [xdp_object, tc_object] {
        let shown = path.display();
        let object = fs::metadata(path).map_err(|error| format!("read {shown}: {error}"))?;
        if object.len() == 0 {
            return Err(format!("parse {shown}: the file is empty"));
        }
    }
    fs::metadata(BTF).map_err(|error| format!("the kernel has no BTF: {error}"))?;
    make_pin_dir(pin_dir)?;
    match xdp::holder(index) {
        Some(holder) => Err(format!("XDP on {interface} is held by {holder}")),
        None => Ok(()),
    }
}

fn make_pin_dir(dir: &Path) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|error| why_no_dir(dir, &error))
}

/// Under `/sys/fs/bpf` a directory can be made only once bpffs is mounted there.
fn why_no_dir(dir: &Path, error: &io::Error) -> String {
    let shown = dir.display();
    let mut above = dir.parent().unwrap_or(dir);
    loop {
        match (statfs(above), above.parent()) {
            (Ok(found), _) if found.f_type == BPF_FS_MAGIC => break,
            (Ok(_), _) => return format!("bpffs is not mounted on {}", above.display()),
            (Err(Errno::NOENT), Some(parent)) => above = parent,
            (Err(why), _) => return format!("pin path {shown}: {why}"),
        }
    }
    format!("create pin path {shown}: {error}")
}
