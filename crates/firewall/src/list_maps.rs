//! Single entries of the allow, block and egress lists, as the maps hold them.

use thiserror::Error;
use wafio_host_bpf::{
    FirewallMaps, Map, MapError,
    abi::{AllowVal, BlockVal, IpKey, IpListVal, RULE_BLOCKLIST},
};
use wafio_host_model::{firewall::PortScope, ip::IpPrefix};

use crate::{
    keys::{egress_hash_key, egress_hash_prefix, scope_fields, scopes_of},
    tries::Tries,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum List {
    Allow,
    Block,
    Egress,
}

impl List {
    pub fn name(self) -> &'static str {
        match self {
            Self::Allow => "allowlist",
            Self::Block => "blocklist",
            Self::Egress => "egress blocklist",
        }
    }
}

#[derive(Debug, Error)]
pub(crate) enum ListError {
    #[error(
        "the attached XDP object predates prefix IP lists (wafio_allow4/wafio_block4); update the eBPF objects with \
         the agent"
    )]
    MapsMissing,
    #[error("egress subnet map not loaded")]
    EgressSubnetsMissing,
    #[error("IP list exceeds map capacity: {list} map full, {prefix} not added")]
    Full {
        list: &'static str,
        prefix: IpPrefix,
    },
    #[error("{list} {prefix}: {source}")]
    Map {
        list: &'static str,
        prefix: IpPrefix,
        source: MapError,
    },
    /// A walk of a list failed.
    #[error("read the {list}: {source}")]
    Read {
        list: &'static str,
        source: MapError,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub prefix: IpPrefix,
    pub added_ns: u64,
    pub expires_ns: u64,
    pub hits: u64,
    /// Allowlist only; empty allows every port.
    pub ports: Vec<PortScope>,
}

/// The entry to write. `hits` is what the map holds for the prefix now, `None` to look it up.
pub(crate) struct NewEntry<'a> {
    pub prefix: IpPrefix,
    pub added_ns: u64,
    pub expires_ns: u64,
    pub ports: &'a [PortScope],
    pub hits: Option<u64>,
}

/// Replaces the value of the prefix, so that it is never absent, and keeps its hit counter.
pub(crate) fn put(
    maps: &mut FirewallMaps,
    list: List,
    entry: &NewEntry<'_>,
) -> Result<(), ListError> {
    let failed = |source: MapError| match source {
        MapError::Full => ListError::Full {
            list: list.name(),
            prefix: entry.prefix,
        },
        source => ListError::Map {
            list: list.name(),
            prefix: entry.prefix,
            source,
        },
    };
    match list {
        List::Allow => put_allow(maps, entry, failed),
        List::Block => put_block(maps, entry, failed),
        List::Egress => put_egress(maps, entry, failed),
    }
}

fn put_allow(
    maps: &mut FirewallMaps,
    entry: &NewEntry<'_>,
    failed: impl Fn(MapError) -> ListError,
) -> Result<(), ListError> {
    let mut tries = allow_tries(maps)?;
    let prefixlen = u32::from(entry.prefix.length());
    let (flags, nscopes, scopes) = scope_fields(entry.ports);
    let hit_count = match entry.hits {
        Some(hits) => hits,
        // A lookup in a trie also answers with a shorter prefix, whose counter is not ours.
        None => tries
            .get(entry.prefix)
            .map_err(&failed)?
            .filter(|old| old.prefixlen == prefixlen)
            .map_or(0, |old| old.hit_count),
    };
    let value = AllowVal {
        added_ns: entry.added_ns,
        expires_ns: entry.expires_ns,
        hit_count,
        flags,
        nscopes,
        prefixlen,
        scopes,
        pad: 0,
    };
    tries.insert(entry.prefix, &value).map_err(failed)
}

fn put_block(
    maps: &mut FirewallMaps,
    entry: &NewEntry<'_>,
    failed: impl Fn(MapError) -> ListError,
) -> Result<(), ListError> {
    let mut tries = block_tries(maps)?;
    let prefixlen = u32::from(entry.prefix.length());
    let hit_count = match entry.hits {
        Some(hits) => hits,
        None => tries
            .get(entry.prefix)
            .map_err(&failed)?
            .filter(|old| old.prefixlen == prefixlen)
            .map_or(0, |old| old.hit_count),
    };
    let value = BlockVal {
        added_ns: entry.added_ns,
        expires_ns: entry.expires_ns,
        hit_count,
        prefixlen,
        ..BlockVal::default()
    };
    tries.insert(entry.prefix, &value).map_err(failed)
}

fn put_egress(
    maps: &mut FirewallMaps,
    entry: &NewEntry<'_>,
    failed: impl Fn(MapError) -> ListError,
) -> Result<(), ListError> {
    let value = |hits: u64| IpListVal {
        added_ns: entry.added_ns,
        expires_ns: entry.expires_ns,
        rule_type: RULE_BLOCKLIST,
        hit_count: u32::try_from(hits).unwrap_or(u32::MAX),
    };
    let old_hits = |old: Option<IpListVal>| {
        entry
            .hits
            .or_else(|| old.map(|old| old.hit_count.into()))
            .unwrap_or_default()
    };
    if let Some(key) = egress_hash_key(entry.prefix) {
        let old = maps.egress_blocklist.get(&key).map_err(&failed)?;
        let value = value(old_hits(old));
        return maps.egress_blocklist.insert(&key, &value).map_err(failed);
    }
    let mut tries = egress_tries(maps)?;
    let old = match tries.get(entry.prefix).map_err(&failed)? {
        // The value does not say which prefix answered, so the walk decides.
        Some(_) if entry.hits.is_none() => exact_value(&tries, entry.prefix).map_err(&failed)?,
        found => found,
    };
    let value = value(old_hits(old));
    tries.insert(entry.prefix, &value).map_err(failed)
}

fn exact_value(
    tries: &Tries<'_, IpListVal>,
    prefix: IpPrefix,
) -> Result<Option<IpListVal>, MapError> {
    let mut found = None;
    tries.walk(&mut |held, value| {
        if held == prefix {
            found = Some(*value);
        }
    })?;
    Ok(found)
}

/// `false` when the prefix was not there.
pub(crate) fn remove(
    maps: &mut FirewallMaps,
    list: List,
    prefix: IpPrefix,
) -> Result<bool, ListError> {
    let removed = match list {
        List::Allow => allow_tries(maps)?.remove(prefix),
        List::Block => block_tries(maps)?.remove(prefix),
        List::Egress => match egress_hash_key(prefix) {
            Some(key) => maps.egress_blocklist.remove(&key),
            None => egress_tries(maps)?.remove(prefix),
        },
    };
    removed.map_err(|source| ListError::Map {
        list: list.name(),
        prefix,
        source,
    })
}

/// Every entry, expired ones included: IPv4 first, for the egress list its hash before its tries.
pub(crate) fn entries(maps: &mut FirewallMaps, list: List) -> Result<Vec<Entry>, ListError> {
    let failed = |source| ListError::Read {
        list: list.name(),
        source,
    };
    let mut found = Vec::new();
    match list {
        List::Allow => allow_tries(maps)?
            .walk(&mut |prefix, value| {
                found.push(Entry {
                    prefix,
                    added_ns: value.added_ns,
                    expires_ns: value.expires_ns,
                    hits: value.hit_count,
                    ports: scopes_of(value.flags, value.nscopes, &value.scopes),
                });
            })
            .map_err(failed)?,
        List::Block => block_tries(maps)?
            .walk(&mut |prefix, value| {
                found.push(Entry {
                    prefix,
                    added_ns: value.added_ns,
                    expires_ns: value.expires_ns,
                    hits: value.hit_count,
                    ports: Vec::new(),
                });
            })
            .map_err(failed)?,
        List::Egress => {
            egress_hash_entries(maps.egress_blocklist.as_ref(), &mut found).map_err(failed)?;
            // Objects without the tries still list what their hash holds.
            if let Ok(tries) = egress_tries(maps) {
                tries
                    .walk(&mut |prefix, value| found.push(egress_entry(prefix, value)))
                    .map_err(failed)?;
            }
        }
    }
    Ok(found)
}

fn egress_hash_entries(
    hash: &dyn Map<IpKey, IpListVal>,
    found: &mut Vec<Entry>,
) -> Result<(), MapError> {
    hash.for_each(&mut |key, value| {
        if let Some(prefix) = egress_hash_prefix(key) {
            found.push(egress_entry(prefix, value));
        }
    })
}

fn egress_entry(prefix: IpPrefix, value: &IpListVal) -> Entry {
    Entry {
        prefix,
        added_ns: value.added_ns,
        expires_ns: value.expires_ns,
        hits: value.hit_count.into(),
        ports: Vec::new(),
    }
}

/// One of the maps a list is split into; each fills up on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    AllowV4,
    AllowV6,
    BlockV4,
    BlockV6,
    EgressHash,
    EgressV4,
    EgressV6,
}

impl Side {
    /// In the order a replacement writes them.
    pub const ALL: [Self; 7] = [
        Self::AllowV4,
        Self::AllowV6,
        Self::BlockV4,
        Self::BlockV6,
        Self::EgressHash,
        Self::EgressV4,
        Self::EgressV6,
    ];

    pub fn of(list: List, prefix: IpPrefix) -> Self {
        let v4 = prefix.address().is_ipv4();
        match list {
            List::Allow if v4 => Self::AllowV4,
            List::Allow => Self::AllowV6,
            List::Block if v4 => Self::BlockV4,
            List::Block => Self::BlockV6,
            List::Egress if egress_hash_key(prefix).is_some() => Self::EgressHash,
            List::Egress if v4 => Self::EgressV4,
            List::Egress => Self::EgressV6,
        }
    }

    pub fn list(self) -> List {
        match self {
            Self::AllowV4 | Self::AllowV6 => List::Allow,
            Self::BlockV4 | Self::BlockV6 => List::Block,
            Self::EgressHash | Self::EgressV4 | Self::EgressV6 => List::Egress,
        }
    }

    /// The list and the map, as an error names them.
    pub fn name(self) -> &'static str {
        match self {
            Self::AllowV4 => "allowlist (IPv4)",
            Self::AllowV6 => "allowlist (IPv6)",
            Self::BlockV4 => "blocklist (IPv4)",
            Self::BlockV6 => "blocklist (IPv6)",
            Self::EgressHash => "egress blocklist (hash)",
            Self::EgressV4 => "egress blocklist (IPv4 prefixes)",
            Self::EgressV6 => "egress blocklist (IPv6 prefixes)",
        }
    }

    /// The entries the map takes; 0 when the objects lack it.
    pub fn capacity(self, maps: &mut FirewallMaps) -> u32 {
        let v6 = matches!(self, Self::AllowV6 | Self::BlockV6 | Self::EgressV6);
        let capacity = match self {
            Self::AllowV4 | Self::AllowV6 => allow_tries(maps).map(|tries| tries.capacity(v6)),
            Self::BlockV4 | Self::BlockV6 => block_tries(maps).map(|tries| tries.capacity(v6)),
            Self::EgressHash => Ok(maps.egress_blocklist.capacity()),
            Self::EgressV4 | Self::EgressV6 => egress_tries(maps).map(|tries| tries.capacity(v6)),
        };
        capacity.unwrap_or_default()
    }
}

fn allow_tries(maps: &mut FirewallMaps) -> Result<Tries<'_, AllowVal>, ListError> {
    match (maps.allow4.as_mut(), maps.allow6.as_mut()) {
        (Some(v4), Some(v6)) => Ok(Tries {
            v4: v4.as_mut(),
            v6: v6.as_mut(),
        }),
        _ => Err(ListError::MapsMissing),
    }
}

fn block_tries(maps: &mut FirewallMaps) -> Result<Tries<'_, BlockVal>, ListError> {
    match (maps.block4.as_mut(), maps.block6.as_mut()) {
        (Some(v4), Some(v6)) => Ok(Tries {
            v4: v4.as_mut(),
            v6: v6.as_mut(),
        }),
        _ => Err(ListError::MapsMissing),
    }
}

fn egress_tries(maps: &mut FirewallMaps) -> Result<Tries<'_, IpListVal>, ListError> {
    match (maps.egress_subnet4.as_mut(), maps.egress_subnet6.as_mut()) {
        (Some(v4), Some(v6)) => Ok(Tries {
            v4: v4.as_mut(),
            v6: v6.as_mut(),
        }),
        _ => Err(ListError::EgressSubnetsMissing),
    }
}
