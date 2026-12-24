//! Runs one packet through a loaded program, without an interface.

use aya::{
    Ebpf,
    programs::{ProgramError, SchedClassifier, TestRun, TestRunOptions, Xdp},
};

use super::{FirewallHook, tc, xdp};
use crate::{AttachError, errno_of, loader::chain};

/// The verdict of the program of `hook` for `packet`, an Ethernet frame.
pub(super) fn verdict(
    xdp_object: &Ebpf,
    tc_object: &Ebpf,
    hook: FirewallHook,
    packet: &[u8],
) -> Result<u32, AttachError> {
    let (object, name) = match hook {
        FirewallHook::Xdp => (xdp_object, xdp::ENTRY),
        FirewallHook::TcIngress | FirewallHook::TcEgress => (tc_object, tc::program_of(hook)),
    };
    let failed = |reason, errno| AttachError::Program {
        program: format!("{name} on a test packet"),
        reason,
        errno,
    };
    let program = object
        .program(name)
        .ok_or_else(|| failed("the object has no such program".to_owned(), None))?;
    let mut options = TestRunOptions::new();
    options.data_in = Some(packet);
    let result = || -> Result<u32, ProgramError> {
        let result = if hook == FirewallHook::Xdp {
            <&Xdp>::try_from(program)?.test_run(options)?
        } else {
            <&SchedClassifier>::try_from(program)?.test_run(options)?
        };
        Ok(result.return_value)
    };
    result().map_err(|error| failed(chain(&error), errno_of(&error)))
}
