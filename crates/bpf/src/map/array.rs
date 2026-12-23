//! Array and per-CPU array maps of the kernel: every index below the capacity holds a value, and none can go.

use std::io;

use aya::{
    Pod,
    maps::{self, Array, MapData, PerCpuArray, PerCpuValues},
};

use super::{BoxMap, Map, NO_EXIST, PerCpu, found, inserted, kernel_error, take};
use crate::MapError;

struct Single<V: Pod>(Array<MapData, V>);

struct EveryCpu<V: Pod>(PerCpuArray<MapData, V>);

pub(crate) fn array<V: Pod + Send>(
    name: &'static str,
    map: aya::maps::Map,
) -> Result<BoxMap<u32, V>, MapError> {
    let map = Array::try_from(map).map_err(|error| take::layout(name, &error))?;
    Ok(Box::new(Single(map)))
}

pub(crate) fn per_cpu_array<V: Pod + Send>(
    name: &'static str,
    map: aya::maps::Map,
) -> Result<BoxMap<u32, PerCpu<V>>, MapError> {
    let map = PerCpuArray::try_from(map).map_err(|error| take::layout(name, &error))?;
    Ok(Box::new(EveryCpu(map)))
}

fn cannot_remove() -> MapError {
    let reason = "an array entry cannot be removed";
    MapError::Io(io::Error::new(io::ErrorKind::Unsupported, reason))
}

/// Every index of an array, in order.
fn walk<V>(
    len: u32,
    get: impl Fn(&u32) -> Result<Option<V>, MapError>,
    visit: &mut dyn FnMut(&u32, &V),
) -> Result<(), MapError> {
    for index in 0..len {
        if let Some(value) = get(&index)? {
            visit(&index, &value);
        }
    }
    Ok(())
}

impl<V: Pod + Send> Map<u32, V> for Single<V> {
    fn get(&self, index: &u32) -> Result<Option<V>, MapError> {
        if *index >= self.0.len() {
            return Ok(None);
        }
        found(self.0.get(index, 0))
    }

    fn insert(&mut self, index: &u32, value: &V) -> Result<(), MapError> {
        self.0.set(*index, value, 0).map_err(kernel_error)
    }

    fn insert_new(&mut self, index: &u32, value: &V) -> Result<bool, MapError> {
        inserted(self.0.set(*index, value, NO_EXIST))
    }

    fn remove(&mut self, _: &u32) -> Result<bool, MapError> {
        Err(cannot_remove())
    }

    fn for_each(&self, visit: &mut dyn FnMut(&u32, &V)) -> Result<(), MapError> {
        walk(self.0.len(), |index| self.get(index), visit)
    }

    fn capacity(&self) -> u32 {
        self.0.len()
    }
}

impl<V: Pod + Send> EveryCpu<V> {
    fn set(&mut self, index: u32, value: &PerCpu<V>, flags: u64) -> Result<(), maps::MapError> {
        let values = PerCpuValues::try_from(value.0.clone())?;
        self.0.set(index, values, flags)
    }
}

impl<V: Pod + Send> Map<u32, PerCpu<V>> for EveryCpu<V> {
    fn get(&self, index: &u32) -> Result<Option<PerCpu<V>>, MapError> {
        if *index >= self.0.len() {
            return Ok(None);
        }
        let values = found(self.0.get(index, 0))?;
        Ok(values.map(|values| PerCpu(values.to_vec())))
    }

    fn insert(&mut self, index: &u32, value: &PerCpu<V>) -> Result<(), MapError> {
        self.set(*index, value, 0).map_err(kernel_error)
    }

    fn insert_new(&mut self, index: &u32, value: &PerCpu<V>) -> Result<bool, MapError> {
        inserted(self.set(*index, value, NO_EXIST))
    }

    fn remove(&mut self, _: &u32) -> Result<bool, MapError> {
        Err(cannot_remove())
    }

    fn for_each(&self, visit: &mut dyn FnMut(&u32, &PerCpu<V>)) -> Result<(), MapError> {
        walk(self.0.len(), |index| self.get(index), visit)
    }

    fn capacity(&self) -> u32 {
        self.0.len()
    }
}
