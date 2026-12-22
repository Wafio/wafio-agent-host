//! `#[repr(C)]` mirrors of the keys and values the BPF C declares; a layout change starts in the C.

mod firewall;
mod lsm;
mod trace;

pub use firewall::*;
pub use lsm::*;
pub use trace::*;

/// Declares C structs with their size in bytes. The build fails when the size differs or the compiler adds padding.
macro_rules! c_structs {
    ($($(#[$meta:meta])* struct $name:ident: $size:literal { $($(#[$field_meta:meta])* $field:ident: $ty:ty,)* })*) => {$(
        $(#[$meta])*
        #[repr(C)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name {
            $($(#[$field_meta])* pub $field: $ty,)*
        }

        const _: () = assert!(size_of::<$name>() == $size && 0 $(+ size_of::<$ty>())* == $size);

        #[cfg(test)]
        impl $name {
            pub(crate) const LAYOUT: $crate::abi::Layout = $crate::abi::Layout {
                name: stringify!($name),
                size: $size,
                fields: &[$((
                    stringify!($field),
                    std::mem::offset_of!($name, $field),
                    size_of::<$ty>(),
                )),*],
            };
        }

        // SAFETY: a repr(C) struct of integers and integer arrays; the assertion above rules out padding.
        #[allow(unsafe_code)]
        unsafe impl aya::Pod for $name {}

        impl Default for $name {
            #[allow(unsafe_code)]
            fn default() -> Self {
                // SAFETY: every field is an integer or an integer array, for which zero bytes are a valid value.
                unsafe { std::mem::zeroed() }
            }
        }
    )*};
}
use c_structs;

/// What a test compares with the BTF: each field with its offset and size.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct Layout {
    name: &'static str,
    size: usize,
    fields: &'static [(&'static str, usize, usize)],
}

/// The start of `bytes` as a `T`, or `None` when they are too short.
#[allow(unsafe_code)]
fn read_prefix<T: aya::Pod>(bytes: &[u8]) -> Option<T> {
    // SAFETY: the length is checked, the read may be unaligned, and any bytes are a valid Pod value.
    (bytes.len() >= size_of::<T>()).then(|| unsafe { bytes.as_ptr().cast::<T>().read_unaligned() })
}

#[cfg(test)]
mod tests;
