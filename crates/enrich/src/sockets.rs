use std::path::PathBuf;

/// Where to ask for containers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SocketList {
    /// Docker-compatible sockets, tried in order. containerd's own socket speaks another protocol.
    pub docker: Vec<PathBuf>,
    /// `None` outside a cluster.
    pub kubernetes: Option<KubernetesApi>,
}

/// The API server and the service account files of the pod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KubernetesApi {
    pub host: String,
    pub port: String,
    pub token: PathBuf,
    pub ca: PathBuf,
}
