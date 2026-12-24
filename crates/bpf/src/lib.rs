//! Loads the agent's BPF objects, attaches them, and gives typed access to their maps, rings and perf buffers.
//!
//! The API blocks. Unsafe code of the agent lives here, for the C layouts in [`abi`], the batch lookup of hash maps and
//! the ioctl that reads an inode's generation, and in the one function of the geo crate that maps the country database.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod abi;
mod batch;
mod demand;
mod error;
#[cfg(any(test, feature = "fake"))]
pub mod fake;
mod fdinfo;
mod firewall_maps;
mod firewall_program;
mod inode;
mod loader;
mod lsm_maps;
mod map;
mod netlink;
mod probes;
mod reader;
mod sizing;
mod sys;
mod trace_maps;
mod trace_program;

pub use demand::{DemandProbes, ProbeNeeds};
pub(crate) use error::errno_of;
pub use error::{AttachError, DetachError, LoadError, MapError, ReadError, SizingError};
pub use firewall_maps::FirewallMaps;
pub use firewall_program::{
    FirewallAttachReport, FirewallHook, FirewallProgram, HookRepair, ObjectFeatures, TcAttachment,
    TcHooks, UnfilteredFamily, XdpMode,
};
pub use inode::inode_generation;
pub use lsm_maps::LsmMaps;
pub use map::{BoxMap, Map, PerCpu};
pub use reader::{PerfReader, RingReader, Stop};
pub use sizing::{
    HostMemory, MapScale, MapSizes, MemorySource, ScaleSource, SizedMap, possible_cpus,
};
pub use trace_maps::{EnforceMaps, ProtectMaps, RuntimeMaps, TraceMaps};
pub use trace_program::{
    DemandReport, DroppedProgram, KprobeTwins, LoadReport, TraceAttachReport, TraceDemand,
    TraceLinks, TraceProgram,
};
