//! The addresses the WAF agent bans for a time. A push replaces the operator lists only, so they stay their TTL.

use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

use wafio_host_bpf::{
    FirewallMaps, MapError,
    abi::{IpKey, IpListVal, RULE_BLOCKLIST, RULE_JAIL_PUSH},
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
    /// The last sweep for a push freed nothing, so pushes sweep only as often as anything else.
    nothing_to_evict: bool,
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
    put(maps, state, address, ttl, now, RULE_BLOCKLIST)
}

/// [`add`] for the jail token, which a service user holds: it never ends a jail earlier than it would end without the
/// push, and in a full jail it takes the place of the entries that token pushed longest ago.
pub(crate) fn push(
    maps: &mut FirewallMaps,
    state: &mut JailState,
    address: &str,
    ttl: Duration,
    now: Now,
) -> Result<(), String> {
    put(maps, state, address, ttl, now, RULE_JAIL_PUSH)
}

fn put(
    maps: &mut FirewallMaps,
    state: &mut JailState,
    address: &str,
    ttl: Duration,
    now: Now,
    rule: u32,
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
    let pushed = rule == RULE_JAIL_PUSH;
    let mut value = IpListVal {
        added_ns: now.ktime,
        expires_ns: now.expires_ns(now.wall.checked_add(ttl)),
        rule_type: rule,
        hit_count: held.map_or(0, |held| held.hit_count),
    };
    // A live entry keeps its end and its kind.
    if let Some(held) = held.filter(|held| pushed && held.expires_ns > now.ktime) {
        value.expires_ns = value.expires_ns.max(held.expires_ns);
        value.rule_type = held.rule_type;
    }
    let mut inserted = maps.jail.insert(&key, &value);
    if matches!(inserted, Err(MapError::Full)) {
        let due = state.swept_at.is_none_or(|at| at.elapsed() >= SWEEP_EVERY);
        if due {
            state.swept_at = Some(Instant::now());
        }
        if due || pushed && !state.nothing_to_evict {
            let freed = free(maps, now, pushed).map_err(|error| error.to_string())?;
            if pushed {
                state.nothing_to_evict = freed == 0;
            }
            inserted = maps.jail.insert(&key, &value);
        }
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

/// Removes the entries past their TTL. With `evict` it goes on with the entries pushed longest ago with the jail token
/// until a 64th of the jail is free, so that the next pushes into a full jail do not each read every entry. Entries of
/// the full token stay. Returns how many it removed.
fn free(maps: &mut FirewallMaps, now: Now, evict: bool) -> Result<usize, MapError> {
    let mut gone = Vec::new();
    let mut pushes = Vec::new();
    maps.jail.for_each(&mut |key, value| {
        if now.expired(value.expires_ns) {
            gone.push(*key);
        } else if evict && value.rule_type == RULE_JAIL_PUSH {
            pushes.push((value.added_ns, *key));
        }
    })?;
    let wanted = (maps.jail.capacity() as usize / 64)
        .max(1)
        .saturating_sub(gone.len());
    pushes.sort_unstable_by_key(|&(added, _)| added);
    gone.extend(pushes.into_iter().take(wanted).map(|(_, key)| key));
    for key in &gone {
        maps.jail.remove(key)?;
    }
    Ok(gone.len())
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
