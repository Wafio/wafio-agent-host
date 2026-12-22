//! The processes no kill may hit: the agent, init, and the root daemons the settings name.
//!
//! A process earns the protection by the file it runs, never by its name alone.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod background;
mod defaults;
mod error;
mod identity;
mod images;
mod kernel_set;
mod process;
mod self_check;
mod set;
mod settings;
mod trusted_path;
mod watch;

pub use background::Background;
pub use error::{SettingsError, StartError};
pub use process::{ProcessRef, Protection, start_ticks};
pub use self_check::SelfCheck;
pub use set::ProtectedSet;
pub use settings::{ProtectFlags, ProtectSettings, ProtectValues};
