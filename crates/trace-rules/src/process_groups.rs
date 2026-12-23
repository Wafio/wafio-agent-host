//! Which kind of program a command name stands for, and how loud its access to a file of each tier is.

use wafio_host_model::trace::Severity;

use crate::file_tiers::Tier;

/// A process picks its own name, so a group only ever says what access is expected, never who did it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProcessGroup {
    AuthDaemon,
    PackageManager,
    InitSystem,
    NetworkService,
    Database,
    ContainerRuntime,
    Monitoring,
    WebServer,
    Interpreter,
    Unknown,
}

impl ProcessGroup {
    pub(crate) fn of(comm: &str) -> Self {
        // The arms are ordered: `systemd-resolved` counts as the init system.
        match forked_child_name(comm) {
            "sshd" | "sshd-session" | "sshd-auth" | "login" | "su" | "sudo" | "unix_chkpwd"
            | "passwd" | "chage" | "chpasswd" | "useradd" | "usermod" | "userdel" | "groupadd"
            | "groupmod" | "newgrp" | "gpasswd" | "systemd-logind" | "gdm" | "gdm3" | "lightdm"
            | "sddm" | "xdm" | "polkitd" | "dbus-daemon" | "dbus-broker" | "pam_unix"
            | "pam_sss" | "nss-lookup" | "getent" | "nologin" | "faillock" | "pwck" | "grpck"
            | "cron" | "crond" | "anacron" | "atd" | "sudoedit" | "doas" | "runuser" | "pkexec"
            | "polkit-agent-he" | "unix_update" | "agetty" | "gdm-session-wor" | "sddm-helper"
            | "accounts-daemon" | "chsh" | "chfn" | "groupdel" | "newusers" | "vipw" | "vigr"
            | "pwconv" | "grpconv" => Self::AuthDaemon,
            "apt" | "apt-get" | "apt-cache" | "apt-config" | "dpkg" | "dpkg-deb" | "dpkg-query"
            | "dpkg-reconfigure" | "yum" | "dnf" | "rpm" | "zypper" | "pacman" | "snap"
            | "snapd" | "flatpak" | "pip" | "pip3" | "gem" | "cargo" | "composer" => {
                Self::PackageManager
            }
            "systemd" | "init" | "upstart" | "openrc" | "runit" | "s6-svscan" => Self::InitSystem,
            name if name.starts_with("systemd-") || name.starts_with("sd-") => Self::InitSystem,
            "NetworkManager" | "dhclient" | "dhcpcd" | "udhcpc" | "avahi-daemon" | "nscd"
            | "sssd" | "resolvconf" => Self::NetworkService,
            name if name.ends_with("networkd") || name.starts_with("sssd_") => Self::NetworkService,
            "postgres" | "pg_isready" | "pg_ctl" | "pg_dump" | "psql" | "mysql" | "mysqld"
            | "mysqld_safe" | "mysqldump" | "mongod" | "redis-server" | "clickhouse-server"
            | "mariadbd" => Self::Database,
            "dockerd" | "containerd" | "runc" | "crio" | "crictl" | "buildkitd" | "kubelet"
            | "podman" => Self::ContainerRuntime,
            name if name.starts_with("containerd-shim") || name.starts_with("runc:") => {
                Self::ContainerRuntime
            }
            "prometheus" | "node_exporter" | "telegraf" | "datadog-agent" | "dd-agent"
            | "cloudwatch-agent" | "newrelic-infra" | "elastic-agent" | "fluentd" | "filebeat"
            | "metricbeat" | "zabbix_agent" | "zabbix_agentd" | "collectd" | "statsd" => {
                Self::Monitoring
            }
            name if name.starts_with("wafio") => Self::Monitoring,
            "nginx" | "apache2" | "httpd" | "caddy" | "haproxy" | "lighttpd" | "traefik" => {
                Self::WebServer
            }
            "bash" | "sh" | "dash" | "zsh" | "fish" | "ksh" | "tcsh" | "csh" | "python"
            | "python2" | "python3" | "ruby" | "perl" | "node" | "nodejs" | "php" | "lua"
            | "tclsh" | "expect" => Self::Interpreter,
            _ => Self::Unknown,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::AuthDaemon => "auth_daemon",
            Self::PackageManager => "pkg_manager",
            Self::InitSystem => "init_system",
            Self::NetworkService => "net_service",
            Self::Database => "db_service",
            Self::ContainerRuntime => "container_rt",
            Self::Monitoring => "monitoring",
            Self::WebServer => "web_server",
            Self::Interpreter => "interpreter",
            Self::Unknown => "unknown",
        }
    }

    /// The severity of reading a file of `tier`, for root.
    pub(crate) fn read_severity(self, tier: Tier) -> Severity {
        use Severity::{Critical as C, High as H, Info as I, Low as L, Medium as M};
        // One column for each tier, from `Normal` to `Credential`.
        let row = match self {
            Self::AuthDaemon | Self::InitSystem => [I, I, I, I, I, L],
            Self::PackageManager => [I, I, I, I, L, H],
            Self::NetworkService | Self::Database => [I, I, I, I, M, H],
            Self::ContainerRuntime | Self::Monitoring => [I, I, I, I, L, M],
            Self::WebServer => [I, I, I, M, H, C],
            Self::Interpreter => [I, I, L, M, M, H],
            Self::Unknown => [I, I, L, M, H, C],
        };
        row.get(tier as usize).copied().unwrap_or_default()
    }

    /// The severity expected of an access: a write is one step louder than a read, and a credential file in the hands
    /// of a user who is not root is critical whatever the program.
    pub(crate) fn expected_severity(self, tier: Tier, writes: bool, uid: u32) -> Severity {
        if tier == Tier::Credential && uid != 0 {
            return Severity::Critical;
        }
        let read = self.read_severity(tier);
        if writes && tier > Tier::Normal {
            Severity::from_number(read.number().saturating_add(1)).unwrap_or(Severity::Critical)
        } else {
            read
        }
    }
}

/// systemd names a child it has not yet executed `(name)`.
fn forked_child_name(comm: &str) -> &str {
    if comm.len() < 3 {
        return comm;
    }
    let Some(inner) = comm.strip_prefix('(') else {
        return comm;
    };
    let inner = inner.strip_suffix(')').unwrap_or(inner);
    if inner.is_empty() || inner.contains(['(', ')']) {
        comm
    } else {
        inner
    }
}

#[cfg(test)]
mod tests;
