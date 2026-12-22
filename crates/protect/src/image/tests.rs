use super::*;
use crate::{mounts::Mount, testing::uid};

fn unit_name(image: &ProtectedImage) -> &str {
    std::str::from_utf8(&image.unit)
        .unwrap()
        .trim_end_matches('\0')
}

#[test]
fn openssh_names_keep_the_mark_through_their_own_switch_of_user() {
    for name in ["sshd", "sshd-session", "sshd-auth"] {
        assert_eq!(
            of_name(name).flags,
            PROTECT_ROOT | PROTECT_KEEP_ON_SETUID,
            "{name}"
        );
    }
    for name in ["systemd", "nginx", "my-daemon"] {
        assert_eq!(of_name(name).flags, PROTECT_ROOT, "{name}");
    }
    assert!(from_name_search(&of_name("sshd")) && from_name_search(&of_name("nginx")));
    assert!(!from_name_search(&of_path()));
    assert!(!from_name_search(&of_unit("a.service").unwrap()));
}

#[test]
fn a_unit_name_the_kernel_could_not_compare_has_no_image() {
    let longest = "u".repeat(46);
    assert_eq!(unit_name(&of_unit(&longest).unwrap()), longest);
    for bad in ["", &"u".repeat(47), "a\0b"] {
        assert_eq!(of_unit(bad), None, "{bad:?}");
    }
}

#[test]
fn merging_keeps_the_entry_when_either_source_would() {
    let none = ProtectedImage::default();
    let (root, any) = (of_name("x"), of_path());
    let (a, b) = (of_unit("a.service").unwrap(), of_unit("b.service").unwrap());
    let both = merge(root, a);
    assert_eq!(
        (both.flags, unit_name(&both)),
        (PROTECT_ROOT | PROTECT_UNIT, "a.service")
    );
    assert_eq!(merge(a, root), both);
    assert_eq!(merge(both, a), both);
    assert_eq!(merge(none, a), a);
    assert_eq!(merge(a, none), a);
    for other in [root, a, b, both] {
        assert_eq!(merge(any, other), any);
        assert_eq!(merge(other, any), any);
    }
    // Two units for one file leave neither.
    assert_eq!(merge(a, b), flagged(0));
    assert_eq!(merge(both, b), flagged(PROTECT_ROOT));
}

fn trusting_the_test_user() -> Trust {
    Trust {
        uid: uid(),
        assumed: Vec::new(),
    }
}

/// A file of the trusted user on a writable mount (25); mount 26 is read only.
fn file_on_a_mount() -> (ImageStat, Mounts) {
    let mount = |device, read_only| Mount { device, read_only };
    let mounts = [(25, mount(8 << 20 | 2, false)), (26, mount(7 << 20, true))].into();
    let stat = ImageStat {
        mask: IMAGE_FIELDS,
        mode: 0o100_755,
        uid: uid(),
        inode: 11,
        mount_id: 25,
    };
    (stat, mounts)
}

#[test]
fn the_key_takes_the_device_of_the_mount_and_needs_a_generation_where_files_change() {
    let trust = trusting_the_test_user();
    let (stat, mounts) = file_on_a_mount();
    let key_of = |stat, generation| key(&trust, stat, generation, &mounts);
    let expected = |dev, r#gen| {
        Some(ProtectedImageKey {
            ino: 11,
            dev,
            r#gen,
        })
    };
    assert_eq!(key_of(stat, Some(3)), expected(8 << 20 | 2, 3));
    assert_eq!(
        key_of(stat, None),
        None,
        "no generation on a writable filesystem"
    );
    let read_only = ImageStat {
        mount_id: 26,
        ..stat
    };
    assert_eq!(key_of(read_only, None), expected(7 << 20, 0));
}

type Change = fn(&mut ImageStat);

#[test]
fn anything_but_a_regular_file_of_root_on_a_known_mount_has_no_key() {
    let trust = trusting_the_test_user();
    let (stat, mounts) = file_on_a_mount();
    let changes: [(&str, Change); 8] = [
        ("no mount id from the kernel", |s| {
            s.mask = IMAGE_FIELDS - StatxFlags::MNT_ID
        }),
        ("no owner from the kernel", |s| {
            s.mask = IMAGE_FIELDS - StatxFlags::UID
        }),
        ("a directory", |s| s.mode = 0o040_755),
        ("a FIFO", |s| s.mode = 0o010_755),
        ("writable by its group", |s| s.mode = 0o100_775),
        ("writable by others", |s| s.mode = 0o100_757),
        ("another owner", |s| s.uid += 1),
        ("an unknown mount", |s| s.mount_id = 27),
    ];
    for (what, change) in changes {
        let mut changed = stat;
        change(&mut changed);
        assert_eq!(key(&trust, changed, Some(3), &mounts), None, "{what}");
    }
}
