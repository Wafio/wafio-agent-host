use std::collections::BTreeMap;

use serde::Deserialize;
use wafio_host_golden::load;

use super::*;

const WRITE: u32 = 1;

fn open(path: &str, flags: u32) -> TraceEvent {
    TraceEvent {
        kind: EventKind::OPENAT,
        category: Category::FILE,
        filename: path.into(),
        flags,
        ..TraceEvent::default()
    }
}

#[test]
fn events_get_the_class_the_control_plane_gives_them() {
    #[derive(Deserialize)]
    struct Event {
        event_type: u32,
        category: String,
        severity: u32,
        #[serde(default)]
        filename: String,
        #[serde(default)]
        flags: u32,
        action: u32,
        #[serde(default)]
        outcome_update: bool,
    }
    #[derive(Deserialize)]
    struct Case {
        name: String,
        event: Event,
        #[serde(default)]
        extra_keep_names: BTreeMap<String, u8>,
        expected_noise: bool,
        expected_kept: bool,
        expected_class: String,
    }
    for case in load::<Vec<Case>>("queue_class") {
        let event = TraceEvent {
            kind: case.event.event_type,
            category: case
                .event
                .category
                .split(',')
                .filter_map(Category::from_name)
                .fold(Category::default(), Category::union),
            severity: Severity::from_number(case.event.severity).unwrap(),
            action: Action::from_number(case.event.action).unwrap(),
            filename: case.event.filename.into(),
            flags: case.event.flags,
            outcome_update: case.event.outcome_update,
            ..TraceEvent::default()
        };
        let mut names = KeepNames::builtin();
        for (name, bits) in &case.extra_keep_names {
            names.insert(name, *bits);
        }
        assert_eq!(is_noise(&event), case.expected_noise, "{}", case.name);
        assert_eq!(names.keeps(&event), case.expected_kept, "{}", case.name);
        let class = format!("{:?}", names.class_of(&event)).to_lowercase();
        assert_eq!(class, case.expected_class, "{}", case.name);
    }
}

#[test]
fn only_observed_file_and_network_events_below_medium_are_noise() {
    let event = |category, severity, action| TraceEvent {
        category,
        severity,
        action,
        ..TraceEvent::default()
    };
    let noise = |category, severity| is_noise(&event(category, severity, Action::Monitor));
    let both = Category::FILE.union(Category::NETWORK);

    for category in [Category::FILE, Category::NETWORK, both, Category::default()] {
        assert!(noise(category, Severity::Info), "{category}");
        assert!(noise(category, Severity::Low), "{category}");
        assert!(!noise(category, Severity::Medium), "{category}");
    }
    assert!(!noise(Category::PROCESS, Severity::Info));
    assert!(!noise(Category::SECURITY, Severity::Info));
    assert!(!noise(
        Category::FILE.union(Category::SECURITY),
        Severity::Low
    ));
    for action in [Action::Alert, Action::Kill, Action::Simulate] {
        assert!(
            !is_noise(&event(Category::FILE, Severity::Info, action)),
            "{}",
            action.name()
        );
    }
}

/// What the kernel's shed exemption keeps with the built-in names alone.
#[test]
fn builtin_names_keep_what_the_control_plane_raises() {
    let names = KeepNames::builtin();
    let read = [
        "/etc/shadow",
        "/etc/gshadow",
        "/root/.ssh/id_rsa",
        "/home/u/.ssh/id_ed25519",
        "/etc/ssh/ssh_host_ed25519_key",
        "/etc/ssl/private/site.key",
        "/etc/letsencrypt/live/x/privkey.pem",
        "/home/u/.aws/credentials",
        "/home/u/.docker/config.json",
        "/home/u/.gnupg/secring.gpg",
        "/proc/1234/mem",
        "/proc/1234/environ",
        "/etc/sudoers",
        "/etc/sudoers.d/90-cloud",
        "/etc/pam.d/sshd",
        "/etc/PAM.D/sshd",
        "/etc/security/limits.conf",
        "/etc/crontab",
        "/etc/cron.d/job",
        "/var/spool/cron/crontabs/root",
        "/etc/profile.d/x.sh",
        "/etc/init.d/svc",
        "/etc/rc.local",
        "/home/u/.bashrc",
        "/etc/ld.so.conf.d/x.conf",
        "/etc//shadow",
        "shadow",
        "../sudoers.d/y",
    ];
    for path in read {
        assert!(names.keeps(&open(path, 0)), "{path}");
    }
    let written = [
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/root/.ssh/authorized_keys",
        "/etc/systemd/system/evil.service",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/netplan/01.yaml",
        "/tmp/../etc/sudoers.d/x",
        "x",
    ];
    for path in written {
        assert!(names.keeps(&open(path, WRITE)), "{path}");
    }
    let shed = [
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/root/.ssh/authorized_keys",
        "/etc/hosts",
        "/etc/hostname",
        "/etc/resolv.conf",
        "/etc/systemd/system/x.service",
        "/sys/devices/system/cpu/online",
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "/proc/self/stat",
        "/home/u/.ssh/known_hosts",
        "/tmp/build/a.o",
        "/etc/shadow/x",
        "x",
        "./x",
    ];
    for path in shed {
        assert!(!names.keeps(&open(path, 0)), "{path}");
    }
    // Half of the kernel's map stays free for the names of policies.
    assert!(names.iter().count() <= 512);
}

/// A busy response cache would otherwise fill the ring past shedding, so no part of its path is a kept name.
#[test]
fn opens_in_the_waf_cache_are_not_kept() {
    let names = KeepNames::builtin();
    for path in [
        "/var/cache/wafio-waf",
        "/var/cache/wafio-waf/0b6f3c1e/ab/abcdef0123456789",
        "/var/cache/wafio-waf/0b6f3c1e/tmp/fill.0123456789ab",
    ] {
        for flags in [0, WRITE, 2, 0o1101] {
            assert_eq!(
                names.class_of(&open(path, flags)),
                QueueClass::Noise,
                "{path} {flags:#o}"
            );
        }
    }
}

#[test]
fn a_policy_name_widens_the_bits_of_a_builtin_one() {
    let mut names = KeepNames::builtin();
    let builtin = names.clone();
    names.insert("Hosts", KEEP_NAME);
    names.insert("vault", KEEP_DIRECTORY);
    names.insert("", KEEP_DIRECTORY);

    assert!(names.keeps(&open("/etc/hosts", 0)) && names.keeps(&open("/etc/hosts", WRITE)));
    assert!(names.keeps(&open("/srv/Vault/a/b", 0)));
    assert!(!builtin.keeps(&open("/srv/vault/a/b", 0)));
    assert_eq!(names.iter().count(), builtin.iter().count() + 1);

    let unlink = TraceEvent {
        kind: EventKind::UNLINK,
        ..open("/etc/shadow", 0)
    };
    assert!(!names.keeps(&unlink));
}
