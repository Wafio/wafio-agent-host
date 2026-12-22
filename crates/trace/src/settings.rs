use wafio_host_bpf::{LoadReport, MapSizes, TraceAttachReport};

/// What the loader found out, for the status and for the choices that depend on it.
#[derive(Clone, Debug)]
pub struct TraceSettings {
    pub agent_pid: u32,
    pub load: LoadReport,
    pub attach: TraceAttachReport,
    pub sizes: MapSizes,
}
