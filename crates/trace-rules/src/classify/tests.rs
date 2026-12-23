use serde_json::{Value, json};
use wafio_host_golden::{assert_matches, load};
use wafio_host_model::trace::{Action, Severity, TraceEvent};

use super::*;
use crate::{
    ForwardFilter, Verdict,
    test_events::{event, open},
};

/// `O_PATH` and `O_TMPFILE`.
const PATH_ONLY: u32 = 0o10_000_000;
const TEMPORARY: u32 = 0o20_200_000;

#[derive(serde::Deserialize)]
struct GoldenEvent {
    name: String,
    event: Value,
    expected: Value,
}

/// Whether the control plane would keep the event when no rule or chain says anything.
fn kept(event: &TraceEvent) -> bool {
    ForwardFilter::default().decide(event, None) == Verdict::Send
}

#[test]
fn classifies_the_golden_events() {
    let cases: Vec<GoldenEvent> = load("classify");
    assert!(cases.len() > 200);
    for case in cases {
        let event = event(&case.event);
        let classified = classify(&event);
        let actual = json!({
            "suppressed": false,
            "pre_rule_severity": classified.severity.number(),
            "severity": classified.severity.number(),
            "severity_name": classified.severity.name(),
            "description": classified.description,
            "filename": classified.filename,
            "args": classified.args,
            "stored": kept(&event),
        });
        assert_matches(&case.name, &case.expected, &actual);
    }
}

#[test]
fn matches_the_golden_tables() {
    #[derive(serde::Deserialize)]
    struct Table {
        name: String,
        expected: Value,
    }
    for table in load::<Vec<Table>>("tables") {
        let rows = table.expected.as_array();
        match table.name.as_str() {
            "process_groups" => {
                for row in rows.expect("rows") {
                    let comm = row["comm"].as_str().expect("comm");
                    assert_eq!(ProcessGroup::of(comm).name(), row["group"], "{comm}");
                }
            }
            "file_tiers" => {
                for row in rows.expect("rows") {
                    let path = row["path"].as_str().expect("path");
                    assert_eq!(Tier::of(path) as u64, row["tier"], "{path}");
                }
            }
            "severity_matrix" => {
                for (group, row) in table.expected.as_object().expect("groups") {
                    let tiers = [
                        Tier::Normal,
                        Tier::SystemInfo,
                        Tier::NetworkConfig,
                        Tier::Persistence,
                        Tier::Authentication,
                        Tier::Credential,
                    ];
                    let actual = tiers.map(|tier| of_name(group).read_severity(tier).number());
                    assert_eq!(&json!(actual), row, "{group}");
                }
            }
            "severity_names" => {
                // From one below the scale to one above it.
                let actual: Vec<&str> = (-1..=5)
                    .map(|number: i32| {
                        u32::try_from(number)
                            .ok()
                            .and_then(Severity::from_number)
                            .map_or("unknown", Severity::name)
                    })
                    .collect();
                assert_eq!(json!(actual), table.expected);
            }
            other => panic!("an unknown table: {other}"),
        }
    }
}

fn of_name(name: &str) -> ProcessGroup {
    use ProcessGroup::*;
    [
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
    ]
    .into_iter()
    .find(|group| group.name() == name)
    .expect(name)
}

#[test]
fn a_directory_listing_of_a_key_is_not_an_access() {
    let key = "/etc/letsencrypt/live/example.test/privkey.pem";
    for comm in ["ls", "find", "mv", "sh"] {
        for extra in [0, PATH_ONLY, 0o2_000_000] {
            let event = TraceEvent {
                flags: DIRECTORY_FLAG | extra,
                return_value: -20,
                uid: 1000,
                ..open(comm, key)
            };
            assert!(classify(&event).severity < Severity::Medium && !kept(&event));
        }
    }
    for flags in [0, 0o2_000_000, TEMPORARY | 2] {
        let event = TraceEvent {
            flags,
            uid: 1000,
            ..open("cat", key)
        };
        assert_eq!(classify(&event).severity, Severity::Critical, "{flags:o}");
        assert!(kept(&event));
    }
}

#[test]
fn login_defs_is_public_to_read_and_guarded_to_write() {
    let event = |flags| TraceEvent {
        flags,
        uid: 1000,
        severity: Severity::High,
        ..open("newuidmap", "/etc/login.defs")
    };
    assert_eq!(classify(&event(0)).severity, Severity::Info);
    assert!(!kept(&event(0)));
    for flags in [1, 2, 1 | 64 | 512] {
        assert!(
            classify(&event(flags)).severity >= Severity::High,
            "{flags}"
        );
        assert!(kept(&event(flags)));
    }
}

#[test]
fn the_public_parts_of_a_certificate_directory_are_system_information() {
    let write = |comm, file| TraceEvent {
        flags: 1 | 64 | 512,
        ..open(comm, file)
    };
    for file in [
        "/etc/letsencrypt/live/README",
        "/etc/letsencrypt/live/example.test/README",
    ] {
        let event = write("certbot", file);
        assert!(classify(&event).severity < Severity::Medium && !kept(&event));
    }
    let key = write("certbot", "/etc/letsencrypt/live/example.test/privkey.pem");
    assert_eq!(classify(&key).severity, Severity::Critical);
}

#[test]
fn the_keys_of_the_waf_agent_are_credentials_and_its_cache_is_not() {
    let by_user = |comm, file, flags| TraceEvent {
        flags,
        uid: 1000,
        ..open(comm, file)
    };
    for file in [
        "/var/lib/wafio-waf-agent/tls/0b6f3c1e/key.pem",
        "/var/lib/wafio-waf-agent/tls/acme-account.pem",
    ] {
        let event = by_user("cat", file, 0);
        assert_eq!(classify(&event).severity, Severity::Critical, "{file}");
    }
    let outside = by_user("cat", "/var/lib/wafio-waf-agent/tls/../last-bundle.json", 0);
    let classified = classify(&outside);
    assert_eq!(
        classified.filename,
        "/var/lib/wafio-waf-agent/last-bundle.json"
    );
    assert!(classified.severity < Severity::Critical);

    for file in [
        "/var/cache/wafio-waf/0b6f3c1e/ab/abcdef0123456789",
        "/var/cache/wafio-waf/0b6f3c1e/tmp/fill.0123456789ab",
    ] {
        assert_eq!(Tier::of(file), Tier::Normal);
        for comm in ["wafio-waf-agent", "tokio-rt-worker", "cat", "sh"] {
            for flags in [0, 1, 1 | 64 | 512] {
                let event = by_user(comm, file, flags);
                assert_eq!(classify(&event).severity, Severity::Info);
                assert!(!kept(&event));
            }
        }
    }
}

#[test]
fn a_child_systemd_has_not_executed_counts_as_its_name() {
    for (comm, group) in [
        ("(systemd)", ProcessGroup::InitSystem),
        ("(sd-pam)", ProcessGroup::InitSystem),
        ("(sd-exec-strv", ProcessGroup::InitSystem),
        ("(systemd-stdio)", ProcessGroup::InitSystem),
        ("(sshd)", ProcessGroup::AuthDaemon),
        ("(mandb)", ProcessGroup::Unknown),
        ("()", ProcessGroup::Unknown),
        ("(a(b))", ProcessGroup::Unknown),
        ("runc:[2:INIT]", ProcessGroup::ContainerRuntime),
    ] {
        assert_eq!(ProcessGroup::of(comm), group, "{comm}");
    }
    for file in [
        "/etc/login.defs",
        "/etc/pam.d/common-account",
        "/etc/security/limits.conf",
    ] {
        for comm in ["(systemd)", "(sd-pam)"] {
            let event = open(comm, file);
            let classified = classify(&event);
            assert_eq!(classified.severity, Severity::Info, "{comm} {file}");
            assert!(!classified.description.contains("[escalated]"));
        }
    }
}

#[test]
fn programs_that_use_pam_are_auth_daemons() {
    for comm in [
        "cron",
        "crond",
        "anacron",
        "atd",
        "login",
        "su",
        "sudo",
        "sshd",
        "sshd-session",
        "sshd-auth",
        "systemd-logind",
        "polkitd",
        "polkit-agent-he",
        "runuser",
        "pkexec",
    ] {
        assert_eq!(ProcessGroup::of(comm), ProcessGroup::AuthDaemon, "{comm}");
    }
}

#[test]
fn a_name_never_lowers_a_secret_or_a_write() {
    let high = |event: TraceEvent| TraceEvent {
        severity: Severity::High,
        ..event
    };
    for comm in [
        "sshd",
        "systemd",
        "node_exporter",
        "containerd",
        "(systemd)",
    ] {
        let event = high(open(comm, "/etc/shadow"));
        assert!(classify(&event).severity >= Severity::High, "{comm}");
    }
    for comm in [
        "cron",
        "custom-app",
        "systemd",
        "sshd",
        "postgres",
        "pg_isready",
    ] {
        for flags in [1, 2, 64, 512] {
            for file in ["/etc/passwd", "/etc/shadow", "/etc/pam.d/common-auth"] {
                let event = high(TraceEvent {
                    flags,
                    ..open(comm, file)
                });
                assert!(classify(&event).severity >= Severity::High, "{comm} {file}");
            }
        }
    }
    let keys = high(TraceEvent {
        flags: 2,
        ..open("systemd", "/home/alice/.ssh/authorized_keys")
    });
    assert!(classify(&keys).severity >= Severity::High);
    for file in ["/etc/shadow", "/root/.ssh/id_ed25519"] {
        let event = TraceEvent {
            severity: Severity::Critical,
            ..open("sshd-session", file)
        };
        assert_eq!(classify(&event).severity, Severity::Critical, "{file}");
    }
}

#[test]
fn a_change_of_user_is_not_judged_by_the_program_name() {
    for comm in [
        "sudo", "su", "cron", "sshd", "systemd", "postgres", "unknown",
    ] {
        let event = TraceEvent {
            name: "setuid",
            comm: comm.into(),
            uid: 1001,
            severity: Severity::Critical,
            ..TraceEvent::default()
        };
        assert_eq!(classify(&event).severity, Severity::Critical, "{comm}");
    }
    let socket = TraceEvent {
        name: "socket",
        address_family: 33,
        severity: Severity::Medium,
        ..TraceEvent::default()
    };
    assert_eq!(classify(&socket).severity, Severity::Medium);
}

#[test]
fn an_event_the_kernel_acted_on_keeps_its_severity() {
    for action in [Action::Alert, Action::Kill, Action::Simulate] {
        let event = TraceEvent {
            action,
            severity: Severity::Critical,
            ..open("pg_isready", "/etc/passwd")
        };
        assert_eq!(classify(&event).severity, Severity::Critical);
        assert!(kept(&event));
    }
}

#[test]
fn descriptions_name_the_process_and_the_result() {
    let cron = TraceEvent {
        severity: Severity::Medium,
        ..open("cron", "/etc/pam.d/cron")
    };
    let classified = classify(&cron);
    assert_eq!(classified.severity, Severity::Info);
    assert!(classified.description.contains("cron (auth_daemon)"));

    let miner = TraceEvent {
        severity: Severity::Low,
        ..open("xmrig", "/etc/pam.d/cron")
    };
    assert_eq!(
        classify(&miner).description,
        "[escalated] xmrig (unknown) accessing /etc/pam.d/cron"
    );
    let refused = TraceEvent {
        severity: Severity::High,
        uid: 1000,
        return_value: -13,
        ..open("cat", "/etc/shadow")
    };
    assert_eq!(
        classify(&refused).description,
        "[escalated] cat (unknown) failed to open /etc/shadow"
    );
}

#[test]
fn a_path_that_could_not_be_resolved_is_marked_once() {
    let mut event = TraceEvent {
        name: "unlink",
        filename: "x/y".into(),
        path_unresolved: true,
        ..TraceEvent::default()
    };
    assert_eq!(classify(&event).description, " [path-unresolved]");
    event.description = classify(&event).description.into_owned().into();
    assert_eq!(classify(&event).description, " [path-unresolved]");
}

#[test]
fn a_filename_is_dropped_where_the_event_has_none() {
    for name in [
        "sendto",
        "connect",
        "connect_exit",
        "socket",
        "accept",
        "setuid",
        "setgid",
        "kill",
        "bpf",
        "exec_exit",
    ] {
        let event = TraceEvent {
            name,
            filename: "/etc/shadow".into(),
            ..TraceEvent::default()
        };
        assert_eq!(classify(&event).filename, "", "{name}");
    }
    for name in [
        "openat",
        "execve",
        "mount",
        "chown",
        "clone",
        "memfd_create",
    ] {
        let event = TraceEvent {
            name,
            filename: "/etc/shadow".into(),
            ..TraceEvent::default()
        };
        assert_eq!(classify(&event).filename, "/etc/shadow", "{name}");
    }
}

/// An open of a credential file, as the kernel reports it.
fn read(comm: &str, uid: u32, file: &str) -> TraceEvent {
    TraceEvent {
        uid,
        severity: Severity::Low,
        ..open(comm, file)
    }
}

#[test]
fn the_usual_client_of_a_users_credential_reads_it_at_medium() {
    let key = "/home/redtech/.ssh/id_ed25519";
    let docker = "/home/redtech/.docker/config.json";
    let ring = "/home/redtech/.gnupg/secring.gpg";
    for (comm, uid, file) in [
        ("ssh", 1000, key),
        ("ssh", 1000, "/home/redtech/.ssh/id_rsa"),
        ("scp", 1000, "/home/redtech/.ssh/id_ecdsa"),
        ("sftp", 1000, "/home/redtech/.ssh/id_dsa"),
        ("ssh-add", 1000, key),
        ("ssh-agent", 1000, key),
        ("git", 1000, key),
        ("git-remote-http", 1000, key),
        ("docker", 1000, docker),
        ("docker-credenti", 1000, docker),
        ("podman", 1000, docker),
        ("helm", 1000, docker),
        ("gcloud", 1000, docker),
        ("aws", 1000, "/home/redtech/.aws/credentials"),
        ("kubectl", 1000, "/home/redtech/.aws/credentials"),
        ("az", 1000, "/home/redtech/.azure/credentials"),
        ("gpg", 1000, ring),
        ("gpg-agent", 1000, ring),
        ("git", 1000, ring),
        ("ssh", 0, "/root/.ssh/id_ed25519"),
        ("docker", 0, "/root/.docker/config.json"),
        ("aws", 0, "/root/.aws/credentials"),
    ] {
        for return_value in [0, -2, -20] {
            let event = TraceEvent {
                return_value,
                ..read(comm, uid, file)
            };
            let classified = classify(&event);
            assert_eq!(classified.severity, Severity::Medium, "{comm} {file}");
            assert!(classified.description.contains("unverified-identity"));
        }
    }
}

#[test]
fn a_credential_read_by_another_program_or_in_another_way_is_critical() {
    let (key, docker) = (
        "/home/redtech/.ssh/id_ed25519",
        "/home/redtech/.docker/config.json",
    );
    let mut critical = vec![
        read("xmrig", 1000, key),
        read("curl", 1000, docker),
        read("docker", 1000, key),
        read("ssh", 1000, docker),
        read("git", 1000, "/home/redtech/.aws/credentials"),
        read("ssh", 1000, "/root/.ssh/id_ed25519"),
        read("ssh", 0, key),
        read("ssh", 1000, "/etc/shadow"),
        read("git-remote", 1000, key),
        read("ssh", 1000, "/home//.ssh/id_ed25519"),
    ];
    for flags in [1, 512] {
        critical.push(TraceEvent {
            flags,
            ..read("ssh", 1000, key)
        });
    }
    for return_value in [-1, -13, -21, -40] {
        critical.push(TraceEvent {
            return_value,
            ..read("ssh", 1000, key)
        });
    }
    // A missing file is no access only for the client that owns the path.
    for return_value in [-2, -20] {
        for event in [
            read("xmrig", 1000, key),
            read("ssh", 1000, docker),
            read("ssh", 1000, "/root/.ssh/id_ed25519"),
            TraceEvent {
                flags: 64 | 1,
                ..read("ssh", 1000, key)
            },
        ] {
            critical.push(TraceEvent {
                return_value,
                ..event
            });
        }
    }
    for event in critical {
        let classified = classify(&event);
        assert_eq!(classified.severity, Severity::Critical, "{event:?}");
        assert!(classified.description.starts_with("[escalated]"));
    }
}

#[test]
fn public_identity_material_is_information_and_lookalikes_are_not_secrets() {
    for file in [
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/login.defs",
    ] {
        let event = TraceEvent {
            severity: Severity::High,
            ..open("custom-app", file)
        };
        assert_eq!(classify(&event).severity, Severity::Info, "{file}");
    }
    for file in [
        "/root/.ssh/id_ed25519.pub",
        "/home/alice/.ssh/authorized_keys",
    ] {
        let event = TraceEvent {
            uid: 1000,
            ..open("reader", file)
        };
        assert_eq!(classify(&event).severity, Severity::Info, "{file}");
    }
    for file in ["/etc/shadowing", "/etc/gshadow-notes", "/etc/sudoers.bak"] {
        assert!(Tier::of(file) < Tier::Authentication, "{file}");
    }
    for file in [
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/ssl/private/key.pem",
        "/etc/letsencrypt/live/example/privkey.pem",
    ] {
        assert!(
            classify(&open("systemd", file)).severity >= Severity::High,
            "{file}"
        );
    }
    for file in [
        "/etc/ssh/ssh_host_ed25519_key.pub",
        "/etc/letsencrypt/live/example/cert.pem",
        "/etc/letsencrypt/live/example/fullchain.pem",
    ] {
        let event = TraceEvent {
            uid: 1000,
            ..open("reader", file)
        };
        assert_eq!(classify(&event).severity, Severity::Info, "{file}");
    }
}
