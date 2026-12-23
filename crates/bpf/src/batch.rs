//! Walks a large hash map with `BPF_MAP_LOOKUP_BATCH`, one syscall for many entries.

use std::{
    ffi::c_long,
    io,
    ops::ControlFlow,
    os::fd::{AsRawFd, BorrowedFd},
    ptr,
};

use aya::Pod;
use rustix::io::Errno;

/// The most entries one call asks for, and the most bytes their buffers take.
const CHUNK: usize = 4096;
const BUFFER_BYTES: usize = 1 << 20;

const LOOKUP_BATCH: c_long = 24;
#[cfg(target_arch = "x86_64")]
const SYS_BPF: c_long = 321;
#[cfg(target_arch = "aarch64")]
const SYS_BPF: c_long = 280;

// From the C library std already links; the workspace takes no libc crate.
#[allow(unsafe_code)]
unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
}

/// The `batch` member of `union bpf_attr`.
#[repr(C)]
struct BatchAttr {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
    flags: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Walk {
    Done,
    /// The kernel cannot walk this map in batches (before 5.6); nothing was visited.
    Unsupported,
}

/// # Safety
///
/// `fd` is not a map, or is a hash map whose keys and values are as large as `K` and `V`.
#[allow(unsafe_code)]
pub(crate) unsafe fn walk<K: Pod, V: Pod>(
    fd: BorrowedFd<'_>,
    max_entries: u32,
    visit: &mut dyn FnMut(&K, &V) -> ControlFlow<()>,
) -> io::Result<Walk> {
    let max_entries = (max_entries as usize).max(1);
    let mut chunk = (BUFFER_BYTES / (size_of::<K>() + size_of::<V>()).max(1))
        .clamp(1, CHUNK)
        .min(max_entries);
    let (mut keys, mut values) = (Vec::<K>::new(), Vec::<V>::new());
    // The place in the map: a bucket number for hash maps, at most a key otherwise.
    let mut from = vec![0; size_of::<K>().max(size_of::<u32>())];
    let mut next = from.clone();
    let mut started = false;
    loop {
        keys.clear();
        values.clear();
        keys.reserve(chunk);
        values.reserve(chunk);
        let mut attr = BatchAttr {
            in_batch: if started { from.as_ptr() as u64 } else { 0 },
            out_batch: next.as_mut_ptr() as u64,
            keys: keys.as_mut_ptr() as u64,
            values: values.as_mut_ptr() as u64,
            count: chunk as u32,
            map_fd: fd.as_raw_fd() as u32,
            elem_flags: 0,
            flags: 0,
        };
        // SAFETY: the buffers hold `count` keys and values of the map's sizes (the caller's promise) and the place
        // holds `max(4, key size)` bytes; all of them outlive the call.
        let status = unsafe {
            syscall(
                SYS_BPF,
                LOOKUP_BATCH,
                ptr::from_mut(&mut attr),
                size_of::<BatchAttr>(),
            )
        };
        let error = (status != 0).then(io::Error::last_os_error);
        let errno = error.as_ref().and_then(io::Error::raw_os_error);
        let last = errno == Some(Errno::NOENT.raw_os_error());
        // Only these two say how many the kernel wrote; a refused call leaves `count` as it was asked.
        if error.is_none() || last {
            let written = (attr.count as usize).min(chunk);
            // SAFETY: the kernel wrote that many keys and values, and any bytes are a valid Pod value.
            unsafe {
                keys.set_len(written);
                values.set_len(written);
            }
        }
        for (key, value) in keys.iter().zip(&values) {
            if visit(key, value).is_break() {
                return Ok(Walk::Done);
            }
        }
        match error {
            None if keys.is_empty() => return Ok(Walk::Done),
            None => {
                from.copy_from_slice(&next);
                started = true;
            }
            Some(_) if last => return Ok(Walk::Done),
            // A bucket holds more than the chunk: ask again from the same place with more room.
            Some(_) if errno == Some(Errno::NOSPC.raw_os_error()) && chunk < max_entries => {
                chunk = chunk.saturating_mul(2).min(max_entries);
            }
            Some(_) if !started => return Ok(Walk::Unsupported),
            Some(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{fs::File, os::fd::AsFd};

    use super::*;

    #[test]
    #[allow(unsafe_code)]
    fn a_refused_first_call_visits_nothing() {
        let not_a_map = File::open("/dev/null").unwrap();
        let mut seen = 0;
        // SAFETY: not a map, so the kernel writes no entry.
        let walk = unsafe {
            walk::<u32, u64>(not_a_map.as_fd(), 16, &mut |_, _| {
                seen += 1;
                ControlFlow::Continue(())
            })
        };
        assert_eq!((walk.unwrap(), seen), (Walk::Unsupported, 0));
    }
}
