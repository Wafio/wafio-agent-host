//! A category set or an address written as text on the stack, so that a condition reads it without an allocation.

use std::{
    fmt::{self, Write},
    net::IpAddr,
};

/// The longest text written here is an IPv6 address.
const CAPACITY: usize = 46;

#[derive(Clone, Copy)]
pub(crate) struct StackText {
    bytes: [u8; CAPACITY],
    len: usize,
}

impl StackText {
    pub(crate) fn of(value: impl fmt::Display) -> Self {
        let mut text = Self::empty();
        // Writing fails only past the capacity, which no category set or address reaches.
        let _ = write!(text, "{value}");
        text
    }

    /// Empty for an event without an address.
    pub(crate) fn address(address: Option<IpAddr>) -> Self {
        address.map_or_else(Self::empty, Self::of)
    }

    pub(crate) fn as_str(&self) -> &str {
        self.bytes
            .get(..self.len)
            .and_then(|written| std::str::from_utf8(written).ok())
            .unwrap_or_default()
    }

    fn empty() -> Self {
        Self {
            bytes: [0; CAPACITY],
            len: 0,
        }
    }
}

impl Write for StackText {
    fn write_str(&mut self, part: &str) -> fmt::Result {
        let end = self.len.checked_add(part.len()).ok_or(fmt::Error)?;
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(part.as_bytes());
        self.len = end;
        Ok(())
    }
}
