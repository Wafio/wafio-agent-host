//! The addresses the WAF agent bans for a time. A push replaces the operator lists only, so they stay their TTL.

use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

use wafio_host_bpf::{
    FirewallMaps, MapError,
    abi::{IpKey, IpListVal, RULE_BLOCKLIST},
};
use wafio_host_model::{firewall::BlocklistEntry, firewall::clip};

use crate::clock::Now;

#[cfg(test)]
mod tests;

/// A sweep reads every entry, and during an attack many addresses a second are jailed: with the jail full of live
/// entries, a sweep for each would cost a CPU.
const SWEEP_EVERY: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
pub(crate) struct JailState {
    /// Addresses a full jail refused since start.
    pub refused: u64,
    swept_at: Option<Instant>,
}

/// Jails one address; prefixes and ranges are refused. A full jail is first freed of the entries past their TTL, which
/// hold their slots until a packet of the address arrives.
pub(crate) fn add(
    maps: &mut FirewallMaps,
    state: &mut JailState,
    address: &str,
    ttl: Duration,
    now: Now,
) -> Result<(), String> {
    let Ok(address) = address.parse::<IpAddr>() else {
        let got = clip(address);
        return Err(format!(
            "invalid IP list entry: the jail takes single addresses, not \"{got}\""
        ));
    };
    let address = address.to_canonical();
    let key = IpKey::from(address);
    let held = maps.jail.get(&key).map_err(|error| error.to_string())?;
    let value = IpListVal {
        added_ns: now.ktime,
        expires_ns: now.expires_ns(now.wall.checked_add(ttl)),
        rule_type: RULE_BLOCKLIST,
        hit_count: held.map_or(0, |held| held.hit_count),
    };
    let mut inserted = maps.jail.insert(&key, &value);
    let due = state.swept_at.is_none_or(|at| at.elapsed() >= SWEEP_EVERY);
    if matches!(inserted, Err(MapError::Full)) && due {
        state.swept_at = Some(Instant::now());
        sweep(maps, now).map_err(|error| error.to_string())?;
        inserted = maps.jail.insert(&key, &value);
    }
    match inserted {
        Ok(()) => Ok(()),
        Err(MapError::Full) => {
            state.refused += 1;
            Err(format!(
                "IP list exceeds map capacity: the jail is full: {address} not jailed"
            ))
        }
        Err(error) => Err(error.to_string()),
    }
}

fn sweep(maps: &mut FirewallMaps, now: Now) -> Result<(), MapError> {
    let mut expired = Vec::new();
    maps.jail.for_each(&mut |key, value| {
        if now.expired(value.expires_ns) {
            expired.push(*key);
        }
    })?;
    for key in expired {
        maps.jail.remove(&key)?;
    }
    Ok(())
}

/// The first `limit` live entries, permanent ones first and then the latest expiry, and how many are live in all.
pub(crate) fn listing(
    maps: &FirewallMaps,
    now: Now,
    limit: usize,
) -> Result<(Vec<BlocklistEntry>, usize), MapError> {
    let mut live = Vec::new();
    maps.jail.for_each(&mut |key, value| {
        if !now.expired(value.expires_ns)
            && let Some(address) = key.address()
        {
            live.push((address, *value));
        }
    })?;
    let total = live.len();
    // 0 is permanent, which sorts first.
    live.sort_by_key(|(_, value)| std::cmp::Reverse(value.expires_ns.wrapping_sub(1)));
    let entries = live
        .into_iter()
        .take(limit)
        .map(|(address, value)| BlocklistEntry {
            ip: address.to_string(),
            added_at: now.wall_of(value.added_ns),
            expires_at: now.deadline_of(value.expires_ns),
            hit_count: value.hit_count,
        })
        .collect();
    Ok((entries, total))
}
