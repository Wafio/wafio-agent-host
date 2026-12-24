//! What brings a running firewall back on the hooks it lost, without a restart of the agent.

use wafio_host_bpf::{AttachError, FirewallHook, HookRepair, XdpMode};
use wafio_host_model::firewall::check_lockout;

use crate::{ApplyError, Firewall, clock::Now, error::NOT_RUNNING, handle::lock, local_change};

impl Firewall {
    /// Drops what is left of the hooks that were detached from the running firewall and lists the missing ones. The
    /// error `InterfaceReplaced` says that nothing can be put back. Call it from a blocking thread.
    pub fn lost_hooks(&self) -> Result<Vec<FirewallHook>, AttachError> {
        let lost = lock(&self.inner.program)
            .as_mut()
            .ok_or(AttachError::NotRunning)?
            .lost_hooks()?;
        self.note_xdp(lost.contains(&FirewallHook::Xdp), None);
        self.read_hooks();
        Ok(lost)
    }

    /// Puts the lost hooks back, but for those in `skip`. XDP goes back only when the policy in the maps passes the
    /// lockout check that a saved policy passes at a start; the refusal is among the failures. Call it from a blocking
    /// thread.
    pub fn repair(&self, skip: &[FirewallHook]) -> Result<HookRepair, AttachError> {
        let mut skip = skip.to_vec();
        let mut refusal = None;
        if !skip.contains(&FirewallHook::Xdp)
            && self.lost_hooks()?.contains(&FirewallHook::Xdp)
            && let Err(why) = self.check_policy_in_force()
        {
            let interface = &self.inner.settings.interface;
            refusal = Some(format!("XDP not put back on {interface}: {why}"));
            skip.push(FirewallHook::Xdp);
        }
        let mut repair = lock(&self.inner.program)
            .as_mut()
            .ok_or(AttachError::NotRunning)?
            .repair(&skip)?;
        repair
            .failures
            .splice(0..0, refusal.map(AttachError::Preflight));
        if repair.restored.contains(&FirewallHook::Xdp) {
            self.note_xdp(false, Some(repair.xdp_mode));
        }
        self.read_hooks();
        Ok(repair)
    }

    /// Tries the address families again that XDP does not filter.
    pub(crate) fn rearm_xdp(&self) {
        let unfiltered = match lock(&self.inner.program).as_mut() {
            Some(program) => program.rearm_xdp().to_vec(),
            None => return,
        };
        self.with_up(|up| {
            if let Some(attached) = up.attached.as_mut() {
                attached.unfiltered = unfiltered;
            }
        });
    }

    fn note_xdp(&self, lost: bool, mode: Option<XdpMode>) {
        self.with_up(|up| {
            if let Some(attached) = up.attached.as_mut() {
                attached.xdp_lost = lost;
                attached.xdp_mode = mode.unwrap_or(attached.xdp_mode);
            }
        });
    }

    /// The lockout check a saved policy passes at a start, on the policy in the maps.
    fn check_policy_in_force(&self) -> Result<(), String> {
        let down = || NOT_RUNNING.to_owned();
        let host = self.host().ok_or_else(down)?;
        self.with_up(|up| {
            let now = Now::read();
            let state =
                local_change::current(&mut up.dataplane, now).map_err(|error| error.to_string())?;
            check_lockout(&state, &host.facts(&up.dataplane, now.wall))
                .map(drop)
                .map_err(|findings| ApplyError::Refused(findings).to_string())
        })
        .unwrap_or_else(|| Err(down()))
    }
}
