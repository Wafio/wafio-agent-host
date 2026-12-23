//! How sensitive the file at a path is.

/// Ordered from a file nobody cares about to credential material.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Tier {
    Normal,
    /// Ordinary system reads: release files, certificates, `/proc/self`.
    SystemInfo,
    NetworkConfig,
    /// Cron, units, shell startup files.
    Persistence,
    /// Accounts, sudo, PAM.
    Authentication,
    /// Password hashes, private keys, cloud credentials.
    Credential,
}

const CREDENTIAL_PREFIXES: [&str; 4] = [
    "/root/.ssh/id_",
    "/etc/ssl/private/",
    "/etc/letsencrypt/live/",
    "/var/lib/wafio-waf-agent/tls/",
];
const CREDENTIAL_SUFFIXES: [&str; 9] = [
    "/.ssh/id_rsa",
    "/.ssh/id_ecdsa",
    "/.ssh/id_ed25519",
    "/.ssh/id_dsa",
    "/.gnupg/secring.gpg",
    "/.aws/credentials",
    "/.azure/credentials",
    "/.docker/config.json",
    "/privkey.pem",
];
const PASSWORD_HASHES: [&str; 3] = ["/etc/shadow", "/etc/gshadow", "/etc/master.passwd"];
const AUTHENTICATION_FILES: [&str; 5] = [
    "/etc/passwd",
    "/etc/group",
    "/etc/sudoers",
    "/etc/login.defs",
    "/etc/nsswitch.conf",
];
const AUTHENTICATION_PREFIXES: [&str; 3] = ["/etc/sudoers.d/", "/etc/security/", "/etc/pam.d/"];
const PERSISTENCE_PREFIXES: [&str; 13] = [
    "/etc/crontab",
    "/etc/cron.",
    "/var/spool/cron/",
    "/etc/profile",
    "/etc/profile.d/",
    "/etc/bash.bashrc",
    "/etc/environment",
    "/etc/init.d/",
    "/etc/rc.d/",
    "/etc/rc.local",
    "/etc/systemd/system/",
    "/etc/systemd/user/",
    "/etc/ld.so.conf",
];
/// Matched anywhere in the path, so that the entries below `autostart` count too.
const PERSISTENCE_PARTS: [&str; 8] = [
    "/.bashrc",
    "/.profile",
    "/.bash_profile",
    "/.bash_login",
    "/.zshrc",
    "/.zprofile",
    "/.zshenv",
    "/.config/autostart/",
];
const NETWORK_PREFIXES: [&str; 8] = [
    "/etc/hosts",
    "/etc/hostname",
    "/etc/resolv.conf",
    "/etc/network/",
    "/etc/NetworkManager/",
    "/etc/netplan/",
    "/etc/nftables.conf",
    "/etc/iptables/",
];
const SYSTEM_INFO_PREFIXES: [&str; 18] = [
    "/etc/os-release",
    "/etc/issue",
    "/etc/motd",
    "/etc/timezone",
    "/etc/ssh/sshd_config",
    "/etc/ssh/ssh_config",
    "/etc/ssl/certs/",
    "/etc/ca-certificates/",
    "/etc/apt/",
    "/etc/yum.repos.d/",
    "/etc/dnf/",
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/net/",
    "/proc/self/",
    "/sys/class/",
    "/sys/kernel/",
    "/sys/devices/",
];
const PUBLIC_SSH_KEY_SUFFIXES: [&str; 6] = [
    "/.ssh/id_rsa.pub",
    "/.ssh/id_ecdsa.pub",
    "/.ssh/id_ed25519.pub",
    "/.ssh/id_dsa.pub",
    "/.ssh/id_ecdsa_sk.pub",
    "/.ssh/id_ed25519_sk.pub",
];
/// The files the chain of a Let's Encrypt certificate is public in.
const PUBLIC_CERTIFICATE_FILES: [&str; 4] =
    ["/cert.pem", "/chain.pem", "/fullchain.pem", "/README"];

impl Tier {
    /// The first rule that fits wins: the public files stand before the prefixes that would rank them as secrets.
    pub(crate) fn of(path: &str) -> Self {
        let starts = |prefixes: &[&str]| prefixes.iter().any(|prefix| path.starts_with(prefix));
        let ends = |suffixes: &[&str]| suffixes.iter().any(|suffix| path.ends_with(suffix));
        let under_proc = path.starts_with("/proc/");
        if path.ends_with("/.ssh/authorized_keys") {
            Self::Authentication
        } else if ends(&PUBLIC_SSH_KEY_SUFFIXES)
            || (path.starts_with("/etc/letsencrypt/live/") && ends(&PUBLIC_CERTIFICATE_FILES))
        {
            Self::SystemInfo
        } else if (path.starts_with("/etc/ssh/ssh_host_") && path.ends_with("_key"))
            || PASSWORD_HASHES.contains(&path)
            || starts(&CREDENTIAL_PREFIXES)
            || ends(&CREDENTIAL_SUFFIXES)
            || (under_proc && path.ends_with("/mem"))
        {
            Self::Credential
        } else if AUTHENTICATION_FILES.contains(&path)
            || starts(&AUTHENTICATION_PREFIXES)
            || (under_proc && path.ends_with("/environ"))
        {
            Self::Authentication
        } else if starts(&PERSISTENCE_PREFIXES)
            || PERSISTENCE_PARTS.iter().any(|part| path.contains(part))
        {
            Self::Persistence
        } else if starts(&NETWORK_PREFIXES) {
            Self::NetworkConfig
        } else if starts(&SYSTEM_INFO_PREFIXES) {
            Self::SystemInfo
        } else {
            Self::Normal
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::SystemInfo => "sysinfo",
            Self::NetworkConfig => "netconfig",
            Self::Persistence => "persistence",
            Self::Authentication => "auth",
            Self::Credential => "credential",
        }
    }
}

/// Files whose content is public by design: the account lists and public SSH material.
pub(crate) fn is_public_identity(path: &str) -> bool {
    path.ends_with("/.ssh/authorized_keys")
        || PUBLIC_SSH_KEY_SUFFIXES
            .iter()
            .any(|suffix| path.ends_with(suffix))
        || matches!(
            path,
            "/etc/passwd" | "/etc/group" | "/etc/nsswitch.conf" | "/etc/login.defs"
        )
}

#[cfg(test)]
mod tests;
