//! The daemons protected without any setting, and the unit each path is bound to.

use wafio_host_brand::{binary_prefix, id, service_prefix};

/// Names of root daemons. OpenSSH 9.8 runs a connection as `sshd-session` and 10.0 the login phase as `sshd-auth`,
/// systemd 255 starts services through `systemd-executor`, and only the nginx master runs as root.
pub(crate) const PROCESS_NAMES: [&str; 10] = [
    "sshd",
    "sshd-session",
    "sshd-auth",
    "systemd",
    "systemd-journald",
    "containerd",
    "dockerd",
    "kubelet",
    "systemd-executor",
    "nginx",
];

/// Paths that count only inside their unit: both programs run as service accounts, so the path alone would let any
/// local user run the genuine binary and be trusted. Only root can put a process into a unit of system.slice.
pub(crate) const UNIT_EXES: [(&str, &str); 4] = [
    (
        concat!("/usr/local/bin/", binary_prefix!(), "-waf-agent"),
        concat!(service_prefix!(), "-waf-agent.service"),
    ),
    (
        concat!("/opt/", id!(), "/", binary_prefix!(), "-waf-agent"),
        concat!(service_prefix!(), "-waf-agent.service"),
    ),
    (
        "/usr/lib/systemd/systemd-networkd",
        "systemd-networkd.service",
    ),
    ("/lib/systemd/systemd-networkd", "systemd-networkd.service"),
];

/// A protected name counts only for a binary under one of these: a name is free to choose anywhere else.
pub(crate) const EXE_DIRS: [&str; 12] = [
    "/usr/sbin/",
    "/usr/bin/",
    "/sbin/",
    "/bin/",
    "/usr/lib/",
    "/usr/lib64/",
    "/lib/",
    "/lib64/",
    "/usr/libexec/",
    "/usr/local/sbin/",
    "/usr/local/bin/",
    "/snap/",
];

/// Where the kernel's image set looks for a protected name. The OpenSSH helpers live in a different one of these on
/// Debian, Fedora and Arch.
pub(crate) const IMAGE_DIRS: [&str; 13] = [
    "/usr/sbin/",
    "/usr/bin/",
    "/sbin/",
    "/bin/",
    "/usr/local/sbin/",
    "/usr/local/bin/",
    "/usr/libexec/",
    "/usr/lib/openssh/",
    "/usr/libexec/openssh/",
    "/usr/lib/ssh/",
    "/usr/libexec/ssh/",
    "/usr/lib/systemd/",
    "/lib/systemd/",
];

/// These drop root and then call setuid(0) to check that it cannot come back, so they keep the mark through their
/// own switch of user.
pub(crate) const USER_SWITCH_NAMES: [&str; 3] = ["sshd", "sshd-session", "sshd-auth"];

/// Shells, interpreters and multi-call binaries: protecting one exempts whatever it runs.
pub(crate) const RISKY_NAMES: [&str; 25] = [
    "sh", "bash", "dash", "zsh", "ash", "ksh", "mksh", "csh", "tcsh", "fish", "busybox", "toybox",
    "env", "sudo", "su", "doas", "node", "nodejs", "deno", "bun", "luajit", "socat", "nc", "ncat",
    "netcat",
];

/// Interpreters whose basename carries a version: python3.12, perl5.36, php8.2.
pub(crate) const RISKY_PREFIXES: [&str; 5] = ["python", "perl", "ruby", "php", "lua"];
