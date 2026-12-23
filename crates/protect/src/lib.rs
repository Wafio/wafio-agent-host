//! The processes no kill may hit: the agent, init, and the root daemons the settings name.
//!
//! A process earns the protection by the file it runs, never by its name alone.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod background;
mod cgroup;
mod defaults;
mod error;
mod exe_link;
mod host;
mod host_exe;
mod identity;
mod image;
mod images;
mod kernel_set;
mod leads;
mod mounts;
mod process;
mod procfs;
mod roster;
mod scan;
mod seen;
mod self_check;
mod set;
mod settings;
mod trust;
mod trusted_path;
mod watch;

pub use background::Background;
pub use error::{SettingsError, StartError};
pub use process::{Glance, ProcessRef, Protection, start_ticks};
pub use self_check::SelfCheck;
pub use set::ProtectedSet;
pub use settings::{ProtectFlags, ProtectSettings, ProtectValues};

#[cfg(test)]
mod testing;
