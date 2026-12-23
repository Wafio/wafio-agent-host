//! The generation of an inode, which tells a file from a later one that got the same number.

use std::{ffi::c_long, os::fd::BorrowedFd};

use rustix::ioctl::{Opcode, Updater, ioctl, opcode};

/// `FS_IOC_GETVERSION`, `_IOR('v', 1, long)`.
const GET_VERSION: Opcode = opcode::read::<c_long>(b'v', 1);

/// The kernel writes an `int` into the `long` the request is named for.
type Buffer = [u32; size_of::<c_long>() / size_of::<u32>()];

/// `NOTTY` on a filesystem that tells no generation.
pub fn inode_generation(file: BorrowedFd<'_>) -> rustix::io::Result<u32> {
    let mut buffer = Buffer::default();
    // SAFETY: the kernel writes at most the size the request names, which is the size of the buffer.
    #[allow(unsafe_code)]
    unsafe {
        ioctl(file, Updater::<GET_VERSION, Buffer>::new(&mut buffer))?;
    }
    Ok(buffer[0])
}

#[cfg(test)]
mod tests {
    use std::{fs::File, os::fd::AsFd};

    use rustix::{
        fs::{Mode, OFlags, open},
        io::Errno,
    };

    use super::*;

    #[test]
    fn the_request_is_the_one_the_kernel_knows() {
        if size_of::<c_long>() == 8 {
            assert_eq!(u64::from(GET_VERSION), 0x8008_7601);
        }
    }

    #[test]
    fn a_file_has_one_generation_or_says_it_has_none() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        let read = inode_generation(file.as_fd());
        assert!(matches!(read, Ok(_) | Err(Errno::NOTTY)), "{read:?}");
        assert_eq!(inode_generation(file.as_fd()), read);
    }

    #[test]
    fn what_the_kernel_refuses_comes_through() {
        let path = open("/", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
        assert_eq!(inode_generation(path.as_fd()), Err(Errno::BADF));
    }
}
