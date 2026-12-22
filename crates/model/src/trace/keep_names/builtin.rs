//! The path components the control plane's classification can raise to medium or higher, so the kernel never sheds
//! them. Reads of the network settings (every name lookup) and of `/sys/devices/system` stay sheddable.

/// Kept when opened as this name, for reading too.
pub(super) const NAMES: &[&str] = &[
    // Credentials.
    "shadow",
    "gshadow",
    "master.passwd",
    "id_rsa",
    "id_ecdsa",
    "id_ed25519",
    "id_dsa",
    "id_ecdsa_sk",
    "id_ed25519_sk",
    "ssh_host_rsa_key",
    "ssh_host_ecdsa_key",
    "ssh_host_ed25519_key",
    "ssh_host_dsa_key",
    "secring.gpg",
    "privkey.pem",
    "credentials",
    // Process memory and environment.
    "mem",
    "environ",
    // Authentication and persistence.
    "sudoers",
    "crontab",
    "profile",
    "bash.bashrc",
    "environment",
    "rc.local",
    "ld.so.conf",
    ".bashrc",
    ".profile",
    ".bash_profile",
    ".bash_login",
    ".zshrc",
    ".zprofile",
    ".zshenv",
];

/// Everything below them is kept.
pub(super) const DIRECTORIES: &[&str] = &[
    "private",
    ".aws",
    ".azure",
    ".docker",
    // The WAF agent's key directory, by its parent: every TLS client on RHEL reads below a `tls`.
    "wafio-waf-agent",
    "sudoers.d",
    "pam.d",
    "security",
    "cron",
    "crontabs",
    "cron.d",
    "cron.hourly",
    "cron.daily",
    "cron.weekly",
    "cron.monthly",
    "profile.d",
    "init.d",
    "rc.d",
    "ld.so.conf.d",
    "autostart",
];

/// Kept for writes only.
pub(super) const WRITTEN: &[&str] = &[
    // Every `id`, `ls -l` and login reads these; keeping reads would let a loop over them fill the ring.
    "passwd",
    "group",
    "nsswitch.conf",
    "login.defs",
    "authorized_keys",
    "systemd",
    // Network settings.
    "hosts",
    "hostname",
    "resolv.conf",
    "nftables.conf",
    "network",
    "networkmanager",
    "netplan",
    "iptables",
];
