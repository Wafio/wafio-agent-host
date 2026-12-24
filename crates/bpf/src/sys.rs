//! The `bpf` system call, for what aya does not offer.

use std::{
    ffi::{CString, c_long},
    io,
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

#[cfg(target_arch = "x86_64")]
pub(crate) const SYS_BPF: c_long = 321;
#[cfg(target_arch = "aarch64")]
pub(crate) const SYS_BPF: c_long = 280;

const OBJ_GET: c_long = 7;
const F_RDONLY: u32 = 1 << 3;

// From the C library std already links; the workspace takes no libc crate.
#[allow(unsafe_code)]
unsafe extern "C" {
    pub(crate) fn syscall(number: c_long, ...) -> c_long;
}

/// The `obj` member of `union bpf_attr`.
#[repr(C)]
struct ObjectAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

/// Opens a pinned map so that the kernel refuses every write through the handle.
#[allow(unsafe_code)]
pub(crate) fn open_pinned_read_only(path: &Path) -> io::Result<OwnedFd> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let attr = ObjectAttr {
        pathname: path.as_ptr() as u64,
        bpf_fd: 0,
        file_flags: F_RDONLY,
    };
    // SAFETY: the attr points at a terminated string that outlives the call, and the size is the attr's own.
    let fd = unsafe { syscall(SYS_BPF, OBJ_GET, &raw const attr, size_of::<ObjectAttr>()) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}
