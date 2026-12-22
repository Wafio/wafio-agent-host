//! Two habits of Go's JSON encoder that serde has no attribute for.

use serde::{Deserialize, Deserializer};

/// Reads `null`, which Go writes for an empty list, as the default value.
pub(crate) fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// `omitempty`: for `skip_serializing_if`.
pub(crate) fn is_empty<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}
