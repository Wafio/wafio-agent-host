use std::path::{Path, PathBuf};

/// Where to ask for containers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SocketList {
    /// Docker-compatible sockets, tried in order. containerd's own socket speaks another protocol.
    pub docker: Vec<PathBuf>,
    /// `None` outside a cluster.
    pub kubernetes: Option<KubernetesApi>,
}

impl SocketList {
    /// The configured socket alone, or else Docker, Podman and, with a runtime directory, rootless Docker.
    pub fn docker_candidates(socket: Option<&str>, runtime_dir: Option<&str>) -> Vec<PathBuf> {
        if let Some(socket) = socket.map(str::trim).filter(|socket| !socket.is_empty()) {
            return vec![socket.into()];
        }
        let rootless = runtime_dir
            .map(Path::new)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join("docker.sock"));
        ["/var/run/docker.sock", "/run/podman/podman.sock"]
            .into_iter()
            .map(PathBuf::from)
            .chain(rootless)
            .collect()
    }
}

/// The API server and the service account files of the pod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KubernetesApi {
    /// Empty means `kubernetes.default.svc` on port 443.
    pub host: String,
    pub port: String,
    pub token: PathBuf,
    pub ca: PathBuf,
}

#[cfg(test)]
mod tests;
