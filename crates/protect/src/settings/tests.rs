use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::json;
use wafio_host_golden::{Case, load};

use super::*;
use crate::testing::settings;

#[derive(Deserialize)]
struct Input {
    flags: Flags,
    env: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Flags {
    names: Option<Vec<String>>,
    exe_paths: Option<Vec<String>>,
    replace_defaults: Option<bool>,
}

#[test]
fn golden_settings() {
    for case in load::<Vec<Case<Input>>>("settings") {
        let Input { flags, env } = &case.input;
        let flags = ProtectFlags {
            names: flags.names.clone(),
            exe_paths: flags.exe_paths.clone(),
            replace_defaults: flags.replace_defaults,
        };
        let value = |name: &str| env.get(&format!("WAFIO_PROTECTED_{name}")).cloned();
        let values = ProtectValues {
            names: value("PROCESSES"),
            exe_paths: value("EXE_PATHS"),
            replace_defaults: value("REPLACE_DEFAULTS"),
        };
        let resolved = match ProtectSettings::resolve(flags, values) {
            Ok(settings) => json!({
                "names": settings.names,
                "exe_paths": settings.exe_paths,
                "replace_defaults": settings.replace_defaults,
            }),
            Err(error) => json!({ "error": error.to_string() }),
        };
        case.check(&resolved);
    }
}

#[test]
fn every_bad_entry_is_refused_with_its_reason() {
    let long_name = "n".repeat(256);
    let long_path = format!("/{}", "p".repeat(4095));
    let names: &[(&str, &str)] = &[
        (" ", "empty entry"),
        ("/usr/sbin/sshd", "basename, not a path"),
        ("..", "path traversal"),
        (".", "path traversal"),
        ("a\\b", "basename, not a path"),
        ("ss\nhd", "control characters"),
        (&long_name, "longer than 255"),
    ];
    let paths: &[(&str, &str)] = &[
        ("", "empty entry"),
        ("bin/agentd", "absolute"),
        ("/opt/acme/../../usr/bin/bash", "path traversal"),
        ("/opt/acme/..", "path traversal"),
        ("/opt/acme/bin/", "not a directory"),
        ("/", "not a directory"),
        ("/opt//acme/agentd", "canonical"),
        ("/opt/./agentd", "canonical"),
        ("/opt/a\0d", "control characters"),
        (&long_path, "longer than 4095"),
    ];
    for (name, reason) in names {
        let refused = settings(&["nginx", name], &[], false).refused();
        assert!(
            refused.len() == 1 && refused[0].contains(reason),
            "{name:?}: {refused:?}"
        );
        assert!(
            refused[0].starts_with("protected process name #2: "),
            "{refused:?}"
        );
    }
    for (path, reason) in paths {
        let refused = settings(&[], &[path], false).refused();
        assert!(
            refused.len() == 1 && refused[0].contains(reason),
            "{path:?}: {refused:?}"
        );
        assert!(
            refused[0].starts_with("protected exe path #1: "),
            "{refused:?}"
        );
    }
}

#[test]
fn what_looks_odd_but_is_a_file_name_is_accepted() {
    let longest_name = "n".repeat(255);
    let longest_path = format!("/{}", "p".repeat(4094));
    let accepted = settings(
        &["nginx", " haproxy ", "my.daemon", "foo..bar", &longest_name],
        &["/usr/lib/postgresql/16/bin/postgres", &longest_path],
        false,
    );
    assert_eq!(accepted.refused(), Vec::<String>::new());
    assert!(settings(&["nginx"], &[], true).refused().is_empty());
    assert!(
        settings(&[], &["/opt/acme/bin/agentd"], true)
            .refused()
            .is_empty()
    );
}

#[test]
fn a_list_holds_at_most_256_entries() {
    let names = vec!["n"; 257];
    let refused = settings(&names, &[], false).refused();
    assert_eq!(
        refused,
        ["protected process names: 257 entries, at most 256 allowed"]
    );
    assert!(settings(&names[..256], &[], false).refused().is_empty());
    let paths = vec!["/opt/a"; 257];
    let refused = settings(&[], &paths, false).refused();
    assert_eq!(
        refused,
        ["protected exe paths: 257 entries, at most 256 allowed"]
    );
}

#[test]
fn every_problem_is_reported_at_once() {
    let refused = settings(&["a/b", ""], &["rel"], false).refused();
    assert_eq!(refused.len(), 3);
    assert_eq!(
        SettingsError::Refused(refused).to_string().lines().count(),
        3
    );
}

#[test]
fn the_environment_takes_the_boolean_spellings_it_always_took() {
    for (text, value) in [
        ("1", true),
        ("t", true),
        ("T", true),
        ("True", true),
        ("0", false),
    ] {
        assert_eq!(replace_from_environment(Some(text)), Ok(value), "{text}");
    }
    for (text, value) in [
        ("F", false),
        ("FALSE", false),
        ("False", false),
        ("", false),
    ] {
        assert_eq!(replace_from_environment(Some(text)), Ok(value), "{text}");
    }
    for text in ["yes", "on", "tRue", "2"] {
        assert!(replace_from_environment(Some(text)).is_err(), "{text}");
    }
}
