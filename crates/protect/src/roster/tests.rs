use serde::Deserialize;
use serde_json::json;
use wafio_host_golden::{Case, load};

use super::*;
use crate::{
    defaults::{EXE_DIRS, IMAGE_DIRS},
    identity::{Check, Identity},
    testing::settings,
};

fn roster(names: &[&str], exe_paths: &[&str], replace: bool) -> Roster {
    let dirs: Vec<String> = EXE_DIRS.map(str::to_owned).into();
    Roster::new(&settings(names, exe_paths, replace), &dirs)
}

#[derive(Deserialize)]
struct Config {
    names: Vec<String>,
    exe_paths: Vec<String>,
    replace_defaults: bool,
}

impl Config {
    fn settings(&self) -> ProtectSettings {
        let names: Vec<&str> = self.names.iter().map(String::as_str).collect();
        let paths: Vec<&str> = self.exe_paths.iter().map(String::as_str).collect();
        settings(&names, &paths, self.replace_defaults)
    }
}

#[derive(Deserialize)]
struct Seen {
    exe: String,
    comm: String,
    host_exe: String,
    host_mnt_ns: String,
    root_uids: String,
    preload: bool,
    kthread: String,
    cgroup: String,
}

#[derive(Deserialize)]
struct IdentityInput {
    config: Config,
    identity: Seen,
}

fn check(text: &str) -> Check {
    match text {
        "yes" => Check::Yes,
        "no" => Check::No,
        "unknown" => Check::Unknown,
        other => panic!("{other}"),
    }
}

impl Seen {
    fn identity(&self) -> Identity {
        Identity {
            exe: (!self.exe.is_empty()).then(|| self.exe.clone().into()),
            comm: self.comm.clone().into(),
            host_exe: check(&self.host_exe),
            host_mnt_ns: check(&self.host_mnt_ns),
            root_uids: check(&self.root_uids),
            preload: self.preload,
            kernel_thread: check(&self.kthread),
            cgroup: Some(self.cgroup.clone()),
            ..Identity::default()
        }
    }
}

#[test]
fn golden_identity() {
    for case in load::<Vec<Case<IdentityInput>>>("identity") {
        let dirs: Vec<String> = EXE_DIRS.map(str::to_owned).into();
        let roster = Roster::new(&case.input.config.settings(), &dirs);
        let identity = case.input.identity.identity();
        let candidate = identity
            .exe
            .as_deref()
            .is_some_and(|link| roster.is_candidate(&ExeLink::parse(link).path));
        let reason = roster.judge(&identity);
        case.check(&json!({
            "candidate": candidate,
            "protected": reason.is_some(),
            "reason": reason.unwrap_or_default(),
        }));
    }
}

#[test]
fn golden_sets() {
    for case in load::<Vec<Case<Config>>>("sets") {
        let settings = case.input.settings();
        let dirs: Vec<String> = EXE_DIRS.map(str::to_owned).into();
        let roster = Roster::new(&settings, &dirs);
        let risky = roster.risky(&Leads::default());
        let strings = |set: &BTreeSet<OsString>| -> Vec<String> {
            set.iter()
                .map(|item| item.to_str().unwrap().to_owned())
                .collect()
        };
        case.check(&json!({
            "error": settings.refused().join("\n"),
            "defaults_replaced": roster.replaced,
            "names": strings(&roster.names),
            "exe_paths": strings(&roster.exes),
            "risky_warning": risky_warning(&risky).unwrap_or_default(),
            "risky": risky,
            "summary": roster.summary(),
        }));
    }
}

/// A verified root process of the host, the identity of a real system daemon.
fn daemon(exe: &str, comm: &str) -> Identity {
    Identity {
        exe: Some(exe.into()),
        comm: comm.into(),
        host_exe: Check::Yes,
        host_mnt_ns: Check::Yes,
        root_uids: Check::Yes,
        ..Identity::default()
    }
}

/// A service account in a namespace of its own, in the given cgroup.
fn service(exe: &str, cgroup: &str) -> Identity {
    Identity {
        root_uids: Check::No,
        host_mnt_ns: Check::No,
        cgroup: (!cgroup.is_empty()).then(|| cgroup.to_owned()),
        ..daemon(exe, "x")
    }
}

fn with(mut identity: Identity, change: impl FnOnce(&mut Identity)) -> Identity {
    change(&mut identity);
    identity
}

fn comm_only(comm: &str, kernel_thread: Check, host_mnt_ns: Check) -> Identity {
    Identity {
        comm: comm.into(),
        kernel_thread,
        host_mnt_ns,
        ..Identity::default()
    }
}

#[track_caller]
fn expect(roster: &Roster, protected: bool, identities: impl IntoIterator<Item = Identity>) {
    for identity in identities {
        assert_eq!(roster.judge(&identity).is_some(), protected, "{identity:?}");
    }
}

fn extras() -> Roster {
    roster(
        &["my-daemon", "bad/name", " "],
        &["/opt/acme/bin/agentd", "relative/exe"],
        false,
    )
}

#[test]
fn every_directory_searched_for_images_is_one_that_names_are_trusted_in() {
    for dir in IMAGE_DIRS {
        assert!(
            dir.ends_with('/') && EXE_DIRS.iter().any(|trusted| dir.starts_with(trusted)),
            "{dir}"
        );
    }
}

#[test]
fn every_failed_or_impossible_check_refuses() {
    let sshd = || daemon("/usr/sbin/sshd", "sshd");
    let gone = || daemon("/usr/sbin/sshd (deleted)", "sshd");
    let agent = || daemon("/opt/acme/bin/agentd", "agentd");
    expect(
        &extras(),
        true,
        [
            sshd(),
            daemon("/usr/lib/systemd/systemd", "systemd"),
            daemon("/usr/bin/containerd", "containerd"),
            daemon("/usr/local/bin/kubelet", "kubelet"),
            daemon("/usr/lib/systemd/systemd-executor", "systemd-executo"),
            daemon("/usr/sbin/nginx", "nginx"),
            gone(),
            // A configured path may run as a service user.
            with(agent(), |i| i.root_uids = Check::No),
        ],
    );
    expect(
        &extras(),
        false,
        [
            with(gone(), |i| i.host_mnt_ns = Check::No),
            with(gone(), |i| i.host_mnt_ns = Check::Unknown),
            with(gone(), |i| i.host_exe = Check::No),
            with(gone(), |i| i.host_exe = Check::Unknown),
            with(daemon("/opt/acme/bin/agentd (deleted)", "agentd"), |i| {
                i.host_exe = Check::No
            }),
            // A container image's file at a protected path.
            with(sshd(), |i| {
                (i.host_exe, i.host_mnt_ns) = (Check::No, Check::No)
            }),
            with(sshd(), |i| i.host_exe = Check::Unknown),
            with(sshd(), |i| i.root_uids = Check::No),
            with(sshd(), |i| i.root_uids = Check::Unknown),
            with(sshd(), |i| i.preload = true),
            with(agent(), |i| i.preload = true),
            with(daemon("/usr/sbin/nginx", "nginx"), |i| {
                i.root_uids = Check::No
            }),
            daemon("/tmp/sshd", "sshd"),
            daemon("/tmp/nginx", "nginx"),
            daemon("/home/user/.cache/dockerd", "dockerd"),
            // The name of a task is its own choice.
            daemon("/usr/bin/python3", "sshd"),
            daemon("/usr/bin/python3", "nginx"),
            daemon("/usr/bin/bash", "bash"),
            // Refused settings never match.
            daemon("/usr/bin/bad/name", "name"),
            daemon("relative/exe", "exe"),
        ],
    );
}

#[test]
fn a_tracer_takes_the_protection_from_every_process_that_is_not_root() {
    let traced =
        |exe: &str, uids| with(daemon(exe, "x"), |i| (i.traced, i.root_uids) = (true, uids));
    let agent = "/opt/acme/bin/agentd";
    expect(
        &extras(),
        true,
        [
            traced(agent, Check::Yes),
            traced("/usr/sbin/sshd", Check::Yes),
        ],
    );
    expect(
        &extras(),
        false,
        [traced(agent, Check::No), traced(agent, Check::Unknown)],
    );
    let own = "/system.slice/wafio-waf-agent.service";
    let waf = with(service("/usr/local/bin/wafio-waf-agent", own), |i| {
        i.traced = true
    });
    expect(&extras(), false, [waf]);
}

#[test]
fn a_comm_decides_only_for_a_kernel_thread_of_the_host() {
    use Check::{No, Unknown, Yes};
    expect(
        &extras(),
        true,
        [
            comm_only("sshd", Yes, Yes),
            comm_only("systemd-journal", Yes, Yes),
            comm_only("sshd\0\0", Yes, Yes),
        ],
    );
    expect(
        &extras(),
        false,
        [
            comm_only("sshd", Unknown, Unknown),
            comm_only("dockerd", No, Yes),
            comm_only("sshd", Yes, Unknown),
            comm_only("sshd", Unknown, No),
            comm_only("bash", Yes, Yes),
            comm_only("", Yes, Yes),
            Identity::default(),
        ],
    );
}

#[test]
fn a_unit_bound_program_counts_only_as_a_direct_member_of_its_unit() {
    const SESSION: &str = "/user.slice/user-1000.slice/session-3.scope";
    for (unit, paths) in [
        (
            "wafio-waf-agent.service",
            [
                "/usr/local/bin/wafio-waf-agent",
                "/opt/wafio/wafio-waf-agent",
            ],
        ),
        (
            "systemd-networkd.service",
            [
                "/usr/lib/systemd/systemd-networkd",
                "/lib/systemd/systemd-networkd",
            ],
        ),
    ] {
        let own = format!("/system.slice/{unit}");
        let user = format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{unit}");
        let sub = format!("{own}/sub");
        for path in paths {
            let deleted = format!("{path} (deleted)");
            // The unit stands in for the mount namespace of a replaced image.
            expect(
                &extras(),
                true,
                [service(path, &own), service(&deleted, &own)],
            );
            expect(
                &extras(),
                false,
                [
                    service(path, SESSION),
                    service(path, &user),
                    service(path, &sub),
                    service(path, ""),
                    service(path, unit),
                    service(&deleted, SESSION),
                    service(&deleted, ""),
                    with(service(path, &own), |i| i.preload = true),
                    with(service(path, &own), |i| i.host_exe = Check::No),
                    with(service(&deleted, &own), |i| i.host_exe = Check::No),
                ],
            );
        }
    }
    expect(
        &extras(),
        false,
        [
            service(
                "/tmp/wafio-waf-agent",
                "/system.slice/wafio-waf-agent.service",
            ),
            service("/opt/wafio/other", "/system.slice/wafio-waf-agent.service"),
            service(
                "/usr/lib/systemd/systemd-resolved",
                "/system.slice/systemd-networkd.service",
            ),
            service(
                "/tmp/systemd-networkd",
                "/system.slice/systemd-networkd.service",
            ),
        ],
    );
}

#[test]
fn replacing_the_defaults_drops_the_built_ins_and_keeps_the_unit_of_a_listed_path() {
    let replaced = roster(&["haproxy"], &[], true);
    expect(&replaced, true, [daemon("/usr/sbin/haproxy", "haproxy")]);
    expect(
        &replaced,
        false,
        [
            daemon("/usr/sbin/sshd", "sshd"),
            daemon("/usr/sbin/nginx", "nginx"),
            daemon("/tmp/haproxy", "haproxy"),
            service(
                "/usr/local/bin/wafio-waf-agent",
                "/system.slice/wafio-waf-agent.service",
            ),
        ],
    );
    let listed = roster(&[], &["/usr/local/bin/wafio-waf-agent"], true);
    let waf = |cgroup| service("/usr/local/bin/wafio-waf-agent", cgroup);
    expect(
        &listed,
        true,
        [waf("/system.slice/wafio-waf-agent.service")],
    );
    expect(
        &listed,
        false,
        [waf("/user.slice/user-1000.slice/session-3.scope")],
    );
}

#[test]
fn a_built_in_path_listed_again_is_not_doubled() {
    let roster = roster(
        &["envoy", " sshd ", "envoy"],
        &["/usr/local/bin/wafio-waf-agent"],
        false,
    );
    assert_eq!(roster.names.len(), PROCESS_NAMES.len() + 1);
    assert_eq!(roster.exes.len(), UNIT_EXES.len());
}

#[test]
fn shells_and_interpreters_are_risky_and_no_built_in_is() {
    let risky = [
        "bash",
        "sh",
        "busybox",
        "env",
        "python3",
        "python3.12",
        "perl5.36",
        "php8.2",
        "ruby",
        "node",
    ];
    for name in risky {
        assert!(is_risky(OsStr::new(name)), "{name}");
    }
    for name in ["nginx", "php-fpm", "postgres", "pythonista", "sshd"] {
        assert!(!is_risky(OsStr::new(name)), "{name}");
    }
    assert!(PROCESS_NAMES.iter().all(|name| !is_risky(OsStr::new(name))));
    let set = roster(&["haproxy"], &[], false);
    assert_eq!(risky_warning(&set.risky(&Leads::default())), None);
}

#[test]
fn a_configured_path_without_a_unit_is_named_at_start() {
    let unit_bound = UNIT_EXES[0].0;
    let settings = settings(&[], &["/opt/tool", unit_bound], false);
    let roster = Roster::new(&settings, &[]);
    let unbound: Vec<&OsStr> = roster.unbound_paths().collect();
    assert_eq!(unbound, [OsStr::new("/opt/tool")]);
}
