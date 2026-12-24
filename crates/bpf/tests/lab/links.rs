//! Takes a BPF link off its hook from outside, as `bpftool link detach` does.

use std::{
    ffi::c_long,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use aya::programs::{links::LinkType, loaded_links};

#[cfg(target_arch = "x86_64")]
const SYS_BPF: c_long = 321;
#[cfg(target_arch = "aarch64")]
const SYS_BPF: c_long = 280;

const LINK_GET_FD_BY_ID: c_long = 30;
const LINK_DETACH: c_long = 34;

#[allow(unsafe_code)]
unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
}

/// The first member of `union bpf_attr` as both commands read it: a link id or a link descriptor.
#[repr(C)]
struct LinkAttr {
    link: u32,
    next_id: u32,
    open_flags: u32,
}

#[allow(unsafe_code)]
fn bpf(command: c_long, link: u32) -> c_long {
    let attr = LinkAttr {
        link,
        next_id: 0,
        open_flags: 0,
    };
    // SAFETY: the kernel reads as many bytes of the attr as the size says.
    let result = unsafe { syscall(SYS_BPF, command, &raw const attr, size_of::<LinkAttr>()) };
    assert!(result >= 0, "bpf {command}: {}", io::Error::last_os_error());
    result
}

/// Detaches every link of the type and returns how many there were.
#[allow(unsafe_code)]
pub fn detach(kind: LinkType) -> usize {
    let ids: Vec<u32> = loaded_links()
        .filter_map(Result::ok)
        .filter(|link| link.link_type().is_ok_and(|found| found == kind))
        .map(|link| link.id())
        .collect();
    for id in &ids {
        let fd = bpf(LINK_GET_FD_BY_ID, *id);
        // SAFETY: the call returned a new descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        bpf(LINK_DETACH, fd.as_raw_fd() as u32);
    }
    ids.len()
}
