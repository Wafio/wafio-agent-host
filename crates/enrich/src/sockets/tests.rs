use std::{collections::HashMap, path::PathBuf};

use wafio_host_golden::{Case, load};

use super::SocketList;

#[test]
fn candidates_match_the_golden_file() {
    for case in load::<Vec<Case<HashMap<String, String>>>>("socket_candidates") {
        let value = |name: &str| case.input.get(name).map(String::as_str);
        case.check(&SocketList::docker_candidates(
            value("WAFIO_CONTAINER_SOCKET"),
            value("XDG_RUNTIME_DIR"),
        ));
    }
}

#[test]
fn no_runtime_directory_gives_no_rootless_socket() {
    let system = ["/var/run/docker.sock", "/run/podman/podman.sock"].map(PathBuf::from);
    for runtime_dir in [None, Some(""), Some("run/user/1000")] {
        assert_eq!(SocketList::docker_candidates(None, runtime_dir), system);
    }
}
