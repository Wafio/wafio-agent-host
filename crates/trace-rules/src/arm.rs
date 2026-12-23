//! What BPF-LSM can deny of the last step of a chain, before the step takes effect.
//!
//! Only a step the kernel can hold to its meaning is armed: events with a hook, a public destination, and properties the
//! process already has. The rest is left to the kill when the chain completes.

use crate::{
    ChainEvent,
    condition::ConditionSpec,
    dest_scope::PUBLIC,
    stage::{StageConditions, list_operand, string_operand},
};

/// The events with a BPF-LSM hook.
const DENIABLE: [&str; 12] = [
    "execve",
    "openat",
    "connect",
    "sendto",
    "finit_module",
    "init_module",
    "bpf",
    "unlink",
    "rename",
    "chmod",
    "chown",
    "socket",
];

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ArmPlan {
    pub(crate) event_names: Vec<String>,
    pub(crate) public_only: bool,
    /// Conditions on the process, which the event before the last step must already meet.
    of_process: StageConditions,
}

impl ArmPlan {
    /// `per_process`: the chain follows one process. A cgroup holds many, so their properties cannot be judged early.
    pub(crate) fn new(per_process: bool, last_stage: &[Option<ConditionSpec>]) -> Option<Self> {
        let mut event_names: Vec<String> = Vec::new();
        let mut named_before = false;
        let mut public_only = false;
        let mut of_process = Vec::new();
        for condition in last_stage.iter().flatten() {
            let (op, value) = (condition.op.as_str(), &condition.value);
            match condition.field.as_str() {
                "event_name" => {
                    let named = match op {
                        "eq" => vec![string_operand(value)],
                        "in" => list_operand(value).unwrap_or_default(),
                        _ => return None,
                    };
                    // All conditions must hold, so only a name that each of them allows completes the chain.
                    if named_before {
                        event_names.retain(|one| named.contains(&one.as_str()));
                        continue;
                    }
                    named_before = true;
                    for name in named {
                        if DENIABLE.contains(&name) && !event_names.iter().any(|one| one == name) {
                            event_names.push(name.to_owned());
                        }
                    }
                }
                "dest_scope" => {
                    let scope = match (op, list_operand(value).as_deref()) {
                        ("in", Some(&[only])) => only,
                        ("eq" | "in", _) => string_operand(value),
                        _ => return None,
                    };
                    if scope != PUBLIC {
                        return None;
                    }
                    public_only = true;
                }
                "comm" | "parent_comm" | "exe_verified" if per_process => {
                    of_process.push(Some(condition));
                }
                _ => return None,
            }
        }
        let only_sends = event_names
            .iter()
            .all(|name| matches!(name.as_str(), "connect" | "sendto"));
        if event_names.is_empty() || (public_only && !only_sends) {
            return None;
        }
        Some(Self {
            event_names,
            public_only,
            of_process: StageConditions::compile(of_process),
        })
    }

    /// Whether the process that just met the stage before the last one can be armed.
    pub(crate) fn fits(&self, event: &ChainEvent<'_>) -> bool {
        self.of_process.is_empty() || self.of_process.hold(event)
    }
}
