use wafio_host_bpf::{LoadReport, MapSizes, TraceAttachReport, TraceDemand};

/// What the loader found out, for the status and for the choices that depend on it.
#[derive(Clone)]
pub struct TraceSettings {
    pub agent_pid: u32,
    pub load: LoadReport,
    pub attach: TraceAttachReport,
    /// The probes on demand, asked for each status; `None` without a loaded program.
    pub demand: Option<TraceDemand>,
    pub sizes: MapSizes,
}
