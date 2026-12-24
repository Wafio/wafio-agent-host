use std::{fs, path::PathBuf};

use super::*;

#[test]
fn preflight_names_what_a_start_would_fail_on() {
    let root = tempfile::tempdir().unwrap();
    let file = |name: &str, text: &str| -> PathBuf {
        let path = root.path().join(name);
        fs::write(&path, text).unwrap();
        path
    };
    let (object, empty) = (file("xdp.o", "object"), file("empty.o", ""));
    let pins = root.path().join("pins");
    let why = |xdp: &Path, interface: &str, pins: &Path| {
        FirewallProgram::preflight(xdp, &object, interface, pins)
            .unwrap_err()
            .to_string()
    };

    assert_eq!(
        why(&object, "nope0", &pins),
        "interface \"nope0\": Link not found"
    );
    let gone = root.path().join("gone.o");
    assert!(why(&gone, "lo", &pins).starts_with(&format!("read {}: ", gone.display())));
    assert_eq!(
        why(&empty, "lo", &pins),
        format!("parse {}: the file is empty", empty.display())
    );
    if !Path::new("/sys/kernel/btf/vmlinux").exists() {
        return;
    }
    // No directory can be made under a file.
    assert_eq!(
        why(&object, "lo", &object.join("pins")),
        format!("bpffs is not mounted on {}", object.display())
    );
    FirewallProgram::preflight(&object, &object, "lo", &pins).unwrap();
    assert!(pins.is_dir());
}

#[test]
fn an_interface_is_replaced_when_it_is_gone_or_its_name_moved() {
    let lo = interface_index("lo").unwrap();
    assert!(!replaced("lo", lo));
    // A renamed interface keeps its index, so a name nobody has says nothing.
    assert!(!replaced("nope0", lo));
    assert!(replaced("lo", lo + 1_000_000));
}

#[test]
fn a_failure_that_decides_on_another_try_is_returned_first() {
    let failure = |errno: Errno| AttachError::Program {
        program: "wafio_tc_ingress".to_owned(),
        reason: errno.to_string(),
        errno: Some(errno.raw_os_error()),
    };
    let first = |errors| most_telling(errors).map(|error| error.to_string());
    let text = |errno| Some(failure(errno).to_string());

    assert_eq!(
        first(vec![failure(Errno::PERM), failure(Errno::INVAL)]),
        text(Errno::INVAL)
    );
    assert_eq!(
        first(vec![failure(Errno::INVAL), failure(Errno::NOMEM)]),
        text(Errno::NOMEM)
    );
    assert_eq!(first(Vec::new()), None);
}
