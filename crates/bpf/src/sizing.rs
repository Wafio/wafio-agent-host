//! One formula sizes the preallocated maps from the host's memory, never above the size the object declares.

mod memory;
#[cfg(test)]
mod tests;

use std::{fmt, fmt::Write as _, io, str::FromStr};

pub use memory::{HostMemory, MemorySource};

use crate::SizingError;

/// The memory from which every map has its declared size.
const FULL_SCALE_BYTES: u64 = 8 << 30;

/// The one map sized in bytes, a ring of a power of two.
const RING: &str = "trace_events";
const RING_MIN: u32 = 4 << 20;
const RING_MAX: u32 = 16 << 20;

/// A hash or LRU map the formula scales.
struct Row {
    name: &'static str,
    /// The size the object declares.
    ceiling: u32,
    /// What a small server still needs.
    floor: u32,
    /// Entries each CPU adds to the floor of an LRU map: each CPU holds free nodes back, so a smaller map evicts
    /// early. 0 for a hash map.
    per_cpu: u32,
    /// Key, value and about 64 bytes of kernel overhead.
    entry_bytes: u64,
}

const fn row(name: &'static str, ceiling: u32, floor: u32, per_cpu: u32, entry_bytes: u64) -> Row {
    Row {
        name,
        ceiling,
        floor,
        per_cpu,
        entry_bytes,
    }
}

/// `wafio_egress_blocklist` is not here: the kernel allocates it on insert.
const TABLE: [Row; 9] = [
    // Concurrent flows of a small server; an evicted flow is tracked again.
    row("wafio_conntrack", 500_000, 65_536, 1024, 152),
    // Clients that wait for a UDP answer: at most a quarter of the table above, so a new flow costs no more.
    row("wafio_conntrack_in", 100_000, 16_384, 256, 152),
    // The prune frees 4096 idle sources a second and keeps each for two windows and a second.
    row("wafio_syn_state", 200_000, 16_384, 0, 132),
    row("wafio_rate_state", 100_000, 16_384, 0, 124),
    // About 780 new scanning sources a second with the 10 s window.
    row("wafio_portscan", 100_000, 16_384, 0, 172),
    // Accounting only.
    row("wafio_bandwidth", 100_000, 8_192, 1024, 124),
    // A cache behind the country CIDR tries.
    row("wafio_geoip", 100_000, 16_384, 1024, 88),
    // Distinct application-layer attackers jailed within one TTL.
    row("wafio_jail", 65_536, 16_384, 0, 108),
    // Open syscalls in flight at once.
    row("trace_open_pending", 2_048, 512, 0, 1768),
];

/// The operator's setting: `auto`, or a fixed share of the declared sizes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MapScale {
    Auto,
    Share(f64),
}

impl FromStr for MapScale {
    type Err = SizingError;

    fn from_str(setting: &str) -> Result<Self, Self::Err> {
        let text = setting.trim();
        if text.is_empty() || text.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        // A plain decimal: `f64` alone would also take a sign, an exponent and `inf`.
        let decimal = text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.');
        decimal
            .then(|| text.parse().ok())
            .flatten()
            .filter(|share| is_share(*share))
            .map(Self::Share)
            .ok_or_else(|| SizingError::Scale(setting.to_owned()))
    }
}

fn is_share(share: f64) -> bool {
    share > 0.0 && share <= 1.0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScaleSource {
    Auto,
    Forced,
}

/// The word of the log line and of the status.
impl fmt::Display for ScaleSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Auto => "auto",
            Self::Forced => "forced",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizedMap {
    pub name: &'static str,
    /// Entries, except for `trace_events`, which is in bytes.
    pub max_entries: u32,
    /// The size the object declares.
    pub default_max_entries: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MapSizes {
    pub scale: f64,
    pub source: ScaleSource,
    pub memory: HostMemory,
    pub possible_cpus: u32,
    pub maps: Vec<SizedMap>,
    /// Set when the scale is automatic and the host's memory could not be read: the maps keep the sizes the objects
    /// declare.
    pub warning: Option<String>,
}

impl MapSizes {
    pub fn resolve(
        scale: MapScale,
        memory: HostMemory,
        possible_cpus: u32,
    ) -> Result<Self, SizingError> {
        let mut warning = None;
        let (scale, source) = match scale {
            MapScale::Share(share) if is_share(share) => (share, ScaleSource::Forced),
            MapScale::Share(share) => return Err(SizingError::Scale(share.to_string())),
            MapScale::Auto if memory.source == MemorySource::Unknown => {
                warning = Some(
                    "eBPF map sizing: host memory unreadable (MemTotal not found in meminfo): \
                     using scale 1, the sizes the objects declare"
                        .to_owned(),
                );
                (1.0, ScaleSource::Auto)
            }
            MapScale::Auto => {
                let share = memory.bytes as f64 / FULL_SCALE_BYTES as f64;
                (share.min(1.0), ScaleSource::Auto)
            }
        };
        let possible_cpus = possible_cpus.max(1);
        Ok(Self {
            scale,
            source,
            memory,
            possible_cpus,
            maps: sized_maps(scale, possible_cpus),
            warning,
        })
    }

    pub fn max_entries(&self, map: &str) -> Option<u32> {
        let sized = self.maps.iter().find(|sized| sized.name == map);
        sized.map(|sized| sized.max_entries)
    }

    /// Kernel memory the sized maps take.
    pub fn estimated_bytes(&self) -> u64 {
        let entry_bytes = |name| {
            let row = TABLE.iter().find(|row| row.name == name);
            row.map_or(1, |row| row.entry_bytes)
        };
        self.maps
            .iter()
            .map(|map| u64::from(map.max_entries) * entry_bytes(map.name))
            .sum()
    }

    /// Starts with `eBPF map sizing:`, which operators grep.
    pub fn log_line(&self) -> String {
        let memory = match self.memory.bytes {
            0 => "unknown".to_owned(),
            bytes => format!("{}MiB ({})", bytes >> 20, self.memory.source),
        };
        let mut line = format!(
            "eBPF map sizing: scale={:.3} source={} memory={memory}",
            self.scale, self.source
        );
        for map in &self.maps {
            // Writing to a String cannot fail.
            let _ = if map.name == RING {
                write!(line, " {RING}={}MiB", map.max_entries >> 20)
            } else {
                write!(line, " {}={}", map.name, map.max_entries)
            };
        }
        let _ = write!(line, " est={}MiB", self.estimated_bytes() >> 20);
        line
    }
}

/// The CPUs the kernel may ever bring up, which [`MapSizes::resolve`] takes.
pub fn possible_cpus() -> io::Result<u32> {
    let cpus = aya::util::nr_cpus()
        .map_err(|(path, error)| io::Error::new(error.kind(), format!("{path}: {error}")))?;
    Ok(cpus.get())
}

fn sized_maps(scale: f64, possible_cpus: u32) -> Vec<SizedMap> {
    let mut maps: Vec<SizedMap> = TABLE
        .iter()
        .map(|row| {
            let per_cpus = row.per_cpu.saturating_mul(possible_cpus);
            let floor = row.floor.max(per_cpus.min(row.ceiling));
            let scaled = (f64::from(row.ceiling) * scale) as u32;
            SizedMap {
                name: row.name,
                max_entries: scaled.max(floor).min(row.ceiling),
                default_max_entries: row.ceiling,
            }
        })
        .collect();
    maps.push(SizedMap {
        name: RING,
        max_entries: ring_bytes(scale),
        default_max_entries: RING_MAX,
    });
    maps
}

/// The largest power of two within the share, between the least and the declared size.
fn ring_bytes(scale: f64) -> u32 {
    let wanted = (f64::from(RING_MAX) * scale) as u32;
    match wanted.checked_ilog2() {
        Some(power) if wanted >= RING_MIN => (1 << power).min(RING_MAX),
        _ => RING_MIN,
    }
}
