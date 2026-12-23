//! Writes the compiled tables so that no moment enforces half of them.

use std::thread;
use std::time::Duration;

use tracing::{info, warn};
use wafio_host_bpf::MapError;
use wafio_host_bpf::abi::{LSM_HOOKS, LSM_SLOTS, LsmCtl, LsmSlot};

use super::Lsm;
use super::compile::{Tables, path_key};
use crate::routes::remove_others;

/// Long enough for a hook that runs already to finish with the control it read.
const QUIESCE: Duration = Duration::from_millis(20);

/// The hooks of `wafio_lsm_ctl` that a program runs on.
pub(super) fn attached(hooks: &[String]) -> u64 {
    use wafio_host_bpf::abi::*;
    hooks.iter().fold(0, |mask, name| {
        let hook = match name.as_str() {
            "bprm_check_security" => LSM_HOOK_EXEC,
            "file_open" | "path_mknod" | "path_truncate" => LSM_HOOK_OPEN,
            "socket_connect" => LSM_HOOK_CONNECT,
            "socket_sendmsg" => LSM_HOOK_SEND,
            "kernel_read_file" => LSM_HOOK_MODULE_FILE,
            "kernel_load_data" => LSM_HOOK_MODULE_DATA,
            "bpf" => LSM_HOOK_BPF,
            "path_unlink" | "path_rmdir" => LSM_HOOK_UNLINK,
            "path_rename" => LSM_HOOK_RENAME,
            "path_chmod" => LSM_HOOK_CHMOD,
            "path_chown" => LSM_HOOK_CHOWN,
            "socket_create" => LSM_HOOK_SOCKET,
            _ => return mask,
        };
        mask | 1 << hook
    })
}

impl Lsm {
    /// Brings the maps up to the tables and the gate, unless they are there. A write that fails after matching went off
    /// leaves it off, and a kill policy then only kills; when switching it off fails, the old tables keep denying.
    pub(super) fn sync(&mut self) {
        let enabled = self.tables.enabled || self.chains;
        let same_tables = match &self.written {
            Some((tables, gate)) if *tables == self.tables => {
                if *gate == enabled {
                    return;
                }
                true
            }
            _ => false,
        };
        self.written = None;
        // The gate alone needs no pause: no entry changes under a hook.
        if !same_tables && !self.replace_tables(enabled) {
            return;
        }
        let control = LsmCtl {
            enabled: u32::from(enabled),
            agent_pid: self.agent_pid,
            ..self.tables.ctl
        };
        if let Err(error) = self.maps.ctl.insert(&0, &control) {
            warn!("BPF-LSM: write control: {error}");
            if !same_tables {
                self.active.clear();
            }
            return;
        }
        self.written = Some((self.tables.clone(), enabled));
        self.report();
    }

    /// Policy matching is off while slots, names and paths change, so a slot never pairs with another policy's
    /// entries; the denial for a kill on its way stays as the gate says.
    fn replace_tables(&mut self, enabled: bool) -> bool {
        // Every slot needs every condition, so a hook that reads half of this and half of another control only loses
        // candidates.
        let off = LsmCtl {
            enabled: u32::from(enabled),
            agent_pid: self.agent_pid,
            hook_mask: [0; LSM_HOOKS],
            need_name: u64::MAX,
            need_path: u64::MAX,
            need_extra: u64::MAX,
        };
        if let Err(error) = self.maps.ctl.insert(&0, &off) {
            warn!("BPF-LSM: write control: {error}");
            return false;
        }
        thread::sleep(QUIESCE);
        if let Err(error) = self.write_tables() {
            warn!("BPF-LSM: {error}: no Kill policy denies until the next policy change");
            self.active.clear();
            return false;
        }
        true
    }

    fn write_tables(&mut self) -> Result<(), MapError> {
        let Tables {
            slots,
            names,
            paths,
            ..
        } = &self.tables;
        for index in 0..LSM_SLOTS {
            let slot = slots.get(index).copied().unwrap_or_else(LsmSlot::default);
            self.maps
                .slots
                .insert(&u32::try_from(index).unwrap_or_default(), &slot)?;
        }
        remove_others(&mut self.maps.names, |key| names.contains_key(key))?;
        for (name, mask) in names {
            self.maps.names.insert(name, mask)?;
        }
        remove_others(&mut self.maps.paths, |key| {
            let len = usize::try_from(key.prefixlen / 8).unwrap_or_default();
            key.data.get(..len).is_some_and(|p| paths.contains_key(p))
        })?;
        for (path, mask) in paths {
            self.maps.paths.insert(&path_key(path), mask)?;
        }
        Ok(())
    }

    /// Notes which policies deny on this host: those with a slot on a hook that has its program.
    fn report(&mut self) {
        let hooks = attached(&self.maps.hooks);
        let active: Vec<u32> = (self.tables.policies.iter().enumerate())
            .filter(|(slot, _)| {
                (self.tables.ctl.hook_mask.iter().enumerate())
                    .any(|(hook, mask)| hooks & 1 << hook != 0 && mask & 1 << slot != 0)
            })
            .map(|(_, id)| *id)
            .collect();
        if active != self.active {
            info!(
                "BPF-LSM: {} Kill policies deny in the kernel: {active:?}",
                active.len()
            );
            self.active = active;
        }
    }
}
