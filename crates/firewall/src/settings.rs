use std::path::PathBuf;

use wafio_host_bpf::{MapSizes, XdpMode};

#[derive(Clone, Debug)]
pub struct Settings {
    pub interface: String,
    pub xdp_mode: XdpMode,
    /// Shown in the status.
    pub pin_dir: PathBuf,
    pub sizes: MapSizes,
    /// The port of the configured control plane; 0 without one.
    pub control_plane_port: u16,
}
