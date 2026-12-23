//! BPF-LSM at boot: the kernel command line that `lsm enable|disable|status` manages, and what a run does about the
//! kernel it finds.

pub(crate) mod command;
#[cfg(test)]
mod tests;

use std::{fs, io};

use wafio_host_enforce::LsmState;

/// The security modules the running kernel calls, comma separated.
const KERNEL_LSM_LIST: &str = "/sys/kernel/security/lsm";

/// What the agent does about BPF-LSM at start.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the start of a run does not read it yet")
)]
#[derive(Debug)]
struct LsmPlan {
    attach: bool,
    /// What to report; a failed load replaces it.
    state: LsmState,
    /// For the log.
    note: Option<String>,
}

#[expect(dead_code, reason = "the start of a run does not call it yet")]
fn kernel_lsm_plan() -> LsmPlan {
    plan_lsm(fs::read_to_string(KERNEL_LSM_LIST))
}

/// The kernel accepts a BPF-LSM attach whether or not `bpf` is in the list, but calls the programs only when it is.
fn plan_lsm(list: io::Result<String>) -> LsmPlan {
    let list = match list {
        Ok(list) => list,
        Err(error) => {
            return LsmPlan {
                attach: true,
                state: LsmState::Unverified,
                note: Some(format!(
                    "cannot read the kernel LSM list ({KERNEL_LSM_LIST}: {error}), so whether the kernel runs \
                     BPF-LSM is unknown; attaching the LSM programs anyway"
                )),
            };
        }
    };
    let names: Vec<&str> = list
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    if names.contains(&"bpf") {
        return LsmPlan {
            attach: true,
            state: LsmState::Active,
            note: None,
        };
    }
    let active = if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(",")
    };
    LsmPlan {
        attach: false,
        state: LsmState::KernelLacksBpf,
        note: Some(format!(
            "BPF-LSM is not active in this kernel (active LSMs: {active}; boot parameter lsm=...,bpf needed): Kill \
             policies kill but do not deny the operation"
        )),
    }
}
