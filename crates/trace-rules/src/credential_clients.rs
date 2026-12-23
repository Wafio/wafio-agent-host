//! The programs that read a user's own keys and cloud credentials in normal work.

/// Whether `comm` is a usual reader of the credential file at `path`, which lies in the home of user `uid`.
pub(crate) fn reads_own_credential(path: &str, uid: u32, comm: &str) -> bool {
    let Some(file) = in_own_home(path, uid) else {
        return false;
    };
    match file {
        key if key.starts_with(".ssh/id_") => {
            matches!(
                comm,
                "ssh" | "scp" | "sftp" | "ssh-add" | "ssh-agent" | "git"
            ) || comm.starts_with("git-remote-")
        }
        ".gnupg/secring.gpg" => matches!(comm, "gpg" | "gpg-agent" | "git"),
        ".aws/credentials" | ".azure/credentials" | ".docker/config.json" => {
            matches!(
                comm,
                "docker" | "podman" | "aws" | "az" | "gcloud" | "kubectl" | "helm"
            ) || comm.starts_with("docker-credenti")
        }
        _ => false,
    }
}

/// The path below `/root` for root, below `/home/<any user>` for everyone else.
fn in_own_home(path: &str, uid: u32) -> Option<&str> {
    let file = if uid == 0 {
        path.strip_prefix("/root/")?
    } else {
        let (user, file) = path.strip_prefix("/home/")?.split_once('/')?;
        if user.is_empty() {
            return None;
        }
        file
    };
    (!file.is_empty()).then_some(file)
}
