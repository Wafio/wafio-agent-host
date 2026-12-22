//! Country rules.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use serde::{Deserialize, Serialize};

use super::GuardFinding;
use crate::ip::IpPrefix;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GeoMode {
    /// Drops the listed countries.
    #[default]
    Block,
    /// Drops every public source outside the listed countries.
    Allow,
}

impl GeoMode {
    /// The empty text means block; `None` for an unknown mode.
    pub fn parse(text: &str) -> Option<Self> {
        todo!()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Allow => "allow",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CountryEntry {
    pub code: String,
    pub blocked: bool,
}

/// The ISO 3166-1 alpha-2 code in upper case.
pub fn normalize_country(code: &str) -> Option<[u8; 2]> {
    todo!()
}

/// The merged IPv4 and IPv6 ranges when both fit the maps.
pub fn geo_ranges_fit(
    ranges: Vec<IpPrefix>,
) -> Result<(Vec<IpPrefix>, Vec<IpPrefix>), GuardFinding> {
    todo!()
}
