//! Reads the host. A file that is missing or unreadable leaves its fact empty.

use std::{env, fs, path::Path, process::Command};

use super::{HostInfo, address, parse, unix_now};

fn read(path: &str) -> String {
    fs::read(path)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

fn exists(path: &str) -> bool {
    Path::new(path).exists()
}

/// What stays for the life of the agent.
pub(super) fn fixed(agent_version: &str) -> HostInfo {
    let kernel = rustix::system::uname();
    let cpuinfo = read("/proc/cpuinfo");
    let os_release = read("/etc/os-release");
    let (distro, distro_like) = parse::distro(&os_release);
    let cgroup = read("/proc/self/cgroup");
    let binary_path = binary_path();
    let install_dir = Path::new(&binary_path)
        .parent()
        .map(|dir| dir.display().to_string())
        .unwrap_or_default();
    HostInfo {
        hostname: kernel.nodename().to_string_lossy().into_owned(),
        os: env::consts::OS,
        os_version: parse::os_pretty_name(&os_release).into(),
        kernel_name: kernel.sysname().to_string_lossy().into_owned(),
        kernel_release: kernel.release().to_string_lossy().into_owned(),
        arch: match env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        },
        cpu_count: rustix::thread::sched_getaffinity(None).map_or(1, |set| set.count() as usize),
        cpu_model: parse::cpu_model(&cpuinfo).into(),
        cpu_mhz: parse::cpu_mhz(&cpuinfo),
        memory_total_bytes: parse::mem_total(&read("/proc/meminfo")),
        boot_time: parse::boot_time(&read("/proc/stat")).unwrap_or_else(unix_now),
        agent_version: agent_version.into(),
        agent_kind: "ebpf",
        distro: distro.into(),
        distro_like: distro_like.into(),
        virt_type: virtualization(),
        timezone: timezone(),
        selinux_mode: selinux().into(),
        apparmor: apparmor().into(),
        bpf_lsm: bpf_lsm().into(),
        container_runtime: container_runtime().into(),
        binary_path,
        install_dir,
        service_name: parse::cgroup_unit(&cgroup)
            .map(Into::into)
            .or_else(|| env::var("SYSTEMD_UNIT").ok())
            .unwrap_or_default(),
        service_user: parse::user_name(&read("/etc/passwd"), rustix::process::getuid().as_raw())
            .unwrap_or_default()
            .into(),
        ..HostInfo::default()
    }
}

/// What a running host changes.
pub(super) fn changing(info: &mut HostInfo) {
    let meminfo = read("/proc/meminfo");
    info.memory_used_bytes = parse::mem_used(&meminfo);
    info.memory_free_bytes = parse::mem_available(&meminfo);
    [info.load_avg_1, info.load_avg_5, info.load_avg_15] =
        parse::load_average(&read("/proc/loadavg"));
    if let Ok(root) = rustix::fs::statfs("/") {
        let block = root.f_bsize as u64;
        info.disk_total_bytes = root.f_blocks.saturating_mul(block);
        info.disk_free_bytes = root.f_bavail.saturating_mul(block);
    }
    let primary = address::primary();
    (info.primary_ip, info.primary_interface) = primary.map_or_else(Default::default, |address| {
        (address.ip.to_string(), address.interface)
    });
}

fn binary_path() -> String {
    let Ok(path) = env::current_exe() else {
        return String::new();
    };
    let path = path.display().to_string();
    // An upgrade replaces the file under the running agent.
    path.strip_suffix(" (deleted)").unwrap_or(&path).into()
}

fn virtualization() -> String {
    if exists("/.dockerenv") {
        return "docker".into();
    }
    if let Some(runtime) = parse::cgroup_container(&read("/proc/1/cgroup")) {
        return runtime.into();
    }
    let vendor = read("/sys/class/dmi/id/sys_vendor").to_lowercase();
    let known = [
        ("qemu", "kvm"),
        ("kvm", "kvm"),
        ("vmware", "vmware"),
        ("xen", "xen"),
        ("microsoft", "hyperv"),
        ("amazon ec2", "ec2"),
        ("google", "gcp"),
    ];
    if let Some((_, name)) = known.iter().find(|(mark, _)| vendor.contains(mark)) {
        return (*name).into();
    }
    if let Ok(detected) = Command::new("systemd-detect-virt").output()
        && detected.status.success()
    {
        let name = String::from_utf8_lossy(&detected.stdout);
        match name.trim() {
            "" => {}
            "none" => return "bare-metal".into(),
            name => return name.into(),
        }
    }
    if exists("/sys/class/dmi/id/sys_vendor") {
        "bare-metal".into()
    } else {
        String::new()
    }
}

fn timezone() -> String {
    let named = read("/etc/timezone").trim().to_owned();
    if !named.is_empty() {
        return named;
    }
    if let Ok(link) = fs::read_link("/etc/localtime")
        && let Some((_, zone)) = link.to_string_lossy().split_once("zoneinfo/")
    {
        return zone.into();
    }
    // A copied zone file carries no name; date knows the abbreviation in force.
    Command::new("date")
        .arg("+%Z")
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .unwrap_or_default()
}

fn selinux() -> &'static str {
    match read("/sys/fs/selinux/enforce").trim() {
        "1" => "enforcing",
        "0" => "permissive",
        _ if exists("/sys/fs/selinux") => "disabled",
        _ => "not-installed",
    }
}

fn apparmor() -> &'static str {
    if !exists("/sys/kernel/security/apparmor") {
        return "not-installed";
    }
    match read("/sys/module/apparmor/parameters/enabled").trim() {
        "N" | "n" => "disabled",
        _ => "enabled",
    }
}

fn bpf_lsm() -> &'static str {
    match fs::read_to_string("/sys/kernel/security/lsm") {
        Ok(modules) if modules.contains("bpf") => "enabled",
        Ok(_) => "disabled",
        Err(_) => "unknown",
    }
}

fn container_runtime() -> &'static str {
    [
        ("/var/run/docker.sock", "docker"),
        ("/run/containerd/containerd.sock", "containerd"),
        ("/run/crio/crio.sock", "cri-o"),
        ("/run/podman/podman.sock", "podman"),
    ]
    .into_iter()
    .find_map(|(socket, name)| exists(socket).then_some(name))
    .unwrap_or("none")
}
