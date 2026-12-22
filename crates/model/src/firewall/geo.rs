//! Country rules.

use serde::{Deserialize, Serialize};

use super::{GuardCode, GuardFinding};
use crate::ip::IpPrefix;

/// The ranges each geo trie holds (`GEO_CIDR_MAX_ENTRIES`).
const RANGES_PER_FAMILY: usize = 262_144;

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
        let text = text.trim();
        if text.is_empty() || text.eq_ignore_ascii_case(Self::Block.as_str()) {
            Some(Self::Block)
        } else if text.eq_ignore_ascii_case(Self::Allow.as_str()) {
            Some(Self::Allow)
        } else {
            None
        }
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
    let letters: [u8; 2] = code.trim().as_bytes().try_into().ok()?;
    letters
        .iter()
        .all(u8::is_ascii_alphabetic)
        .then(|| letters.map(|letter| letter.to_ascii_uppercase()))
}

/// The merged IPv4 and IPv6 ranges when both fit the maps.
pub fn geo_ranges_fit(
    ranges: Vec<IpPrefix>,
) -> Result<(Vec<IpPrefix>, Vec<IpPrefix>), GuardFinding> {
    let mut v4 = IpPrefix::merge(ranges);
    let v6 = v4.split_off(v4.partition_point(|range| range.address().is_ipv4()));
    if v4.len() > RANGES_PER_FAMILY || v6.len() > RANGES_PER_FAMILY {
        return Err(GuardFinding::new(
            GuardCode::GeoRangesExceedCapacity,
            format!(
                "the GeoIP ranges of the selected countries exceed the firewall's geo table capacity: {} IPv4 and {} \
                 IPv6 ranges after merging, {RANGES_PER_FAMILY} per family fit; choose fewer countries",
                v4.len(),
                v6.len()
            ),
        ));
    }
    Ok((v4, v6))
}

#[cfg(test)]
mod tests;
