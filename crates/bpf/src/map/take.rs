//! Hands out the maps of loaded objects by name, each once.

use std::fmt::Display;

use aya::{Ebpf, maps::MapData};

use super::{kernel_error, map_data};
use crate::MapError;

/// The loaded objects a map set comes from; the first that has a name gives it.
pub(crate) struct Objects<'a>(pub(crate) Vec<&'a mut Ebpf>);

/// Turns a map of the kernel into the typed one, such as `hash`.
type Open<T> = fn(&'static str, aya::maps::Map) -> Result<T, MapError>;

impl Objects<'_> {
    pub(crate) fn required<T>(&mut self, name: &'static str, open: Open<T>) -> Result<T, MapError> {
        self.optional(name, open)?.ok_or(MapError::Missing(name))
    }

    pub(crate) fn optional<T>(
        &mut self,
        name: &'static str,
        open: Open<T>,
    ) -> Result<Option<T>, MapError> {
        let map = self.0.iter_mut().find_map(|object| object.take_map(name));
        map.map(|map| open(name, map)).transpose()
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.0.iter().any(|object| object.map(name).is_some())
    }

    /// The bytes of one value of a map that is still there.
    pub(crate) fn value_size(&self, name: &'static str) -> Result<Option<u32>, MapError> {
        let Some(map) = self.0.iter().find_map(|object| object.map(name)) else {
            return Ok(None);
        };
        let info = data(name, map)?.info().map_err(kernel_error)?;
        Ok(Some(info.value_size()))
    }
}

pub(crate) fn data<'a>(
    name: &'static str,
    map: &'a aya::maps::Map,
) -> Result<&'a MapData, MapError> {
    map_data(map).ok_or_else(|| layout(name, &"a map of a type the agent does not use"))
}

pub(super) fn layout(name: &'static str, reason: &dyn Display) -> MapError {
    MapError::Layout {
        name,
        reason: reason.to_string(),
    }
}
