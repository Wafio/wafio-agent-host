//! Turns kill policies into the slots, names and paths of the BPF-LSM object.
//!
//! A policy gets a slot for a hook only where a match there is certain to be a match of the matcher on the same
//! operation; the rest of it stays with the kill. The differences are meant, and deny an operation of the same kind by
//! the same process: paths are the kernel's resolved ones, an exec of a script also checks its interpreter, a `sendto`
//! policy also covers `sendmsg` with a destination, an `openat` policy covers `truncate`, `mknod` and creation, an
//! `unlink` policy covers `rmdir`, a `rename` policy checks both names, `chmod` and `chown` cover `fchmod` and
//! `fchown`.

use std::collections::BTreeMap;

use wafio_host_bpf::abi::{
    LSM_HOOK_BPF, LSM_HOOK_CHMOD, LSM_HOOK_CHOWN, LSM_HOOK_CONNECT, LSM_HOOK_EXEC,
    LSM_HOOK_MODULE_DATA, LSM_HOOK_MODULE_FILE, LSM_HOOK_OPEN, LSM_HOOK_RENAME, LSM_HOOK_SEND,
    LSM_HOOK_SOCKET, LSM_HOOK_UNLINK, LSM_NEED_IP, LSM_NEED_PORT, LSM_NEED_UID, LSM_SLOTS, LsmCtl,
    LsmNameKey, LsmPathKey, LsmSlot,
};
use wafio_host_model::trace::{Action, CommMatch, EnforcementPolicy, Severity, match_terms};

use crate::matcher::cut_to_comm;

/// The bytes of a path prefix the object compares.
const PATH_LEN: usize = 256;
/// The ports one slot holds.
const PORTS: usize = 8;

/// The hook inside the call of each event a policy can deny, and the lowest level the trace object gives that event.
/// A policy that asks for more waits for the trace object's verdict. `execveat` shares the exec hook, so only `execve`
/// selects it and such a policy also denies `execveat`, which closes that way around it.
const HOOKS: [(&str, u32, Severity); 12] = [
    ("execve", LSM_HOOK_EXEC, Severity::Info),
    ("openat", LSM_HOOK_OPEN, Severity::Info),
    ("connect", LSM_HOOK_CONNECT, Severity::Info),
    ("sendto", LSM_HOOK_SEND, Severity::Info),
    ("finit_module", LSM_HOOK_MODULE_FILE, Severity::Critical),
    ("init_module", LSM_HOOK_MODULE_DATA, Severity::Critical),
    ("bpf", LSM_HOOK_BPF, Severity::Info),
    ("unlink", LSM_HOOK_UNLINK, Severity::Low),
    ("rename", LSM_HOOK_RENAME, Severity::Low),
    ("chmod", LSM_HOOK_CHMOD, Severity::Low),
    ("chown", LSM_HOOK_CHOWN, Severity::Low),
    ("socket", LSM_HOOK_SOCKET, Severity::Info),
];

/// The hooks that see a destination.
pub(crate) const NETWORK_HOOKS: u64 = 1 << LSM_HOOK_CONNECT | 1 << LSM_HOOK_SEND;
/// The hooks of the events that carry a file name.
const PATH_HOOKS: u64 = 1 << LSM_HOOK_EXEC
    | 1 << LSM_HOOK_OPEN
    | 1 << LSM_HOOK_UNLINK
    | 1 << LSM_HOOK_RENAME
    | 1 << LSM_HOOK_CHMOD
    | 1 << LSM_HOOK_CHOWN;

/// The hook of an event kind, by its exact name.
pub(crate) fn hook_of(event: &str) -> Option<u32> {
    let found = HOOKS.iter().find(|(name, ..)| *name == event);
    found.map(|&(_, hook, _)| hook)
}

/// How many entries the maps of names and paths hold.
#[derive(Clone, Copy)]
pub(super) struct Room {
    pub names: usize,
    pub paths: usize,
}

/// What the agent writes to the maps for one set of policies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Tables {
    /// A kill policy is on, so the object denies, also a process with a kill on its way.
    pub enabled: bool,
    /// Without `enabled` and `agent_pid`, which the writer sets.
    pub ctl: LsmCtl,
    pub slots: Vec<LsmSlot>,
    pub names: BTreeMap<LsmNameKey, u64>,
    /// Path prefix to the slots that name it or a shorter prefix of it.
    pub paths: BTreeMap<Vec<u8>, u64>,
    /// The policy of each slot.
    pub policies: Vec<u32>,
}

/// One policy as it goes into a slot.
struct Compiled {
    hooks: u64,
    slot: LsmSlot,
    names: Vec<LsmNameKey>,
    paths: Vec<Vec<u8>>,
}

/// A name as the object looks it up: cut and padded with zeros.
fn name_key(term: &str) -> LsmNameKey {
    let mut key: LsmNameKey = [0; 64];
    let len = term.len().min(key.len() - 1);
    key[..len].copy_from_slice(&term.as_bytes()[..len]);
    key
}

pub(super) fn path_key(prefix: &[u8]) -> LsmPathKey {
    let mut data = [0; PATH_LEN];
    let len = prefix.len().min(PATH_LEN);
    data[..len].copy_from_slice(&prefix[..len]);
    LsmPathKey {
        prefixlen: u32::try_from(len * 8).unwrap_or_default(),
        data,
    }
}

fn names_of(policy: &EnforcementPolicy) -> Vec<LsmNameKey> {
    let exact = policy.comm_match() == CommMatch::Exact;
    let mut names = Vec::new();
    for term in match_terms(&policy.match_comm) {
        if term.len() < size_of::<LsmNameKey>() {
            names.push(name_key(&term));
        }
        if let Some(cut) = cut_to_comm(&term).filter(|_| exact) {
            names.push(name_key(cut));
        }
    }
    names
}

/// `None` for a policy that no hook can hold to its meaning.
fn compile_policy(policy: &EnforcementPolicy) -> Option<Compiled> {
    let level = policy.parsed_min_severity();
    let kinds = &policy.event_types;
    let selected =
        |name: &str| kinds.is_empty() || kinds.iter().any(|k| k.eq_ignore_ascii_case(name));
    let mut hooks = HOOKS
        .iter()
        .filter(|(name, _, floor)| *floor >= level && selected(name))
        .fold(0, |mask, (_, hook, _)| mask | 1 << hook);
    let mut slot = LsmSlot {
        policy_id: policy.id,
        ..LsmSlot::default()
    };

    let mut names = Vec::new();
    if !policy.match_comm.is_empty() {
        names = names_of(policy);
        if names.is_empty() {
            return None;
        }
    }
    let mut paths = Vec::new();
    if !policy.match_filename.is_empty() {
        // Only an absolute term is a prefix of a resolved path; the others stay with the kill.
        paths = (policy.match_filename.split(','))
            .map(str::trim)
            .filter(|term| term.starts_with('/') && term.len() < PATH_LEN)
            .map(|term| term.as_bytes().to_vec())
            .collect();
        if paths.is_empty() {
            return None;
        }
        hooks &= PATH_HOOKS;
    }
    if let Some(uid) = policy.match_uid {
        slot.flags |= LSM_NEED_UID;
        slot.uid = uid;
    }
    if !policy.match_dest_ip.trim().is_empty() {
        slot.flags |= LSM_NEED_IP;
        slot.ip = policy.destination_ip()?.octets();
        hooks &= NETWORK_HOOKS;
    }
    if !policy.match_dest_port.is_empty() {
        let ports = policy.destination_ports();
        if ports.is_empty() || ports.len() > PORTS {
            return None;
        }
        slot.ports[..ports.len()].copy_from_slice(&ports);
        slot.flags |= LSM_NEED_PORT;
        hooks &= NETWORK_HOOKS;
    }
    (hooks != 0).then_some(Compiled {
        hooks,
        slot,
        names,
        paths,
    })
}

/// Whether `map` holds `keys` besides what it has.
fn fits<K: Ord>(map: &BTreeMap<K, u64>, keys: &[K], room: usize) -> bool {
    let mut new: Vec<&K> = keys.iter().filter(|key| !map.contains_key(*key)).collect();
    new.sort_unstable();
    new.dedup();
    map.len() + new.len() <= room
}

/// The tables of the enabled kill policies among `policies`, which are in ascending order of their ids. A policy that
/// finds no free slot or no room in the maps keeps the kill only.
pub(super) fn compile<'a>(
    policies: impl Iterator<Item = &'a EnforcementPolicy>,
    room: Room,
) -> Tables {
    let mut tables = Tables::default();
    for policy in policies.filter(|p| p.enabled && p.parsed_action() == Action::Kill) {
        tables.enabled = true;
        if tables.slots.len() == LSM_SLOTS {
            break;
        }
        let Some(compiled) = compile_policy(policy) else {
            continue;
        };
        if !fits(&tables.names, &compiled.names, room.names)
            || !fits(&tables.paths, &compiled.paths, room.paths)
        {
            continue;
        }
        let bit = 1u64 << tables.slots.len();
        for (hook, mask) in tables.ctl.hook_mask.iter_mut().enumerate() {
            if compiled.hooks & 1 << hook != 0 {
                *mask |= bit;
            }
        }
        if !compiled.names.is_empty() {
            tables.ctl.need_name |= bit;
        }
        if !compiled.paths.is_empty() {
            tables.ctl.need_path |= bit;
        }
        if compiled.slot.flags != 0 {
            tables.ctl.need_extra |= bit;
        }
        for name in compiled.names {
            *tables.names.entry(name).or_insert(0) |= bit;
        }
        for path in compiled.paths {
            *tables.paths.entry(path).or_insert(0) |= bit;
        }
        tables.slots.push(compiled.slot);
        tables.policies.push(policy.id);
    }
    // The trie answers with the longest prefix only, so that one carries the slots of every shorter prefix too.
    let own = tables.paths.clone();
    for (path, mask) in &mut tables.paths {
        for (_, shorter) in own.iter().filter(|(other, _)| path.starts_with(other)) {
            *mask |= shorter;
        }
    }
    tables
}
