use std::{fmt, path::PathBuf};

/// The files of the client identity. The agent reads them again at each connection, so a renewal needs no restart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
}

#[derive(Clone)]
pub struct StreamSettings {
    /// Host and port.
    pub server: String,
    /// The name in the certificate, when it is not the host of `server`.
    pub server_name: Option<String>,
    pub tls: TlsFiles,
    pub agent_name: String,
    pub hostname: String,
    pub host_key: String,
    pub version: &'static str,
}

impl fmt::Debug for StreamSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamSettings")
            .field("server", &self.server)
            .field("server_name", &self.server_name)
            .field("tls", &self.tls)
            .field("agent_name", &self.agent_name)
            .field("hostname", &self.hostname)
            .field("host_key", &"[hidden]")
            .field("version", &self.version)
            .finish()
    }
}
