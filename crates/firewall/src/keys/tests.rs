//! Keys and port scopes, against the golden cases.

use serde_json::{Value, json};
use wafio_host_golden::{Case, load};
use wafio_host_model::firewall::normalize_scopes;

use super::*;

/// `22/tcp,80-90/udp`, the spelling the golden cases use for a set of scopes.
fn scope_text(ports: &[PortScope]) -> String {
    let one = |port: &PortScope| {
        if port.to == port.from {
            format!("{}/{}", port.from, port.proto)
        } else {
            format!("{}-{}/{}", port.from, port.to, port.proto)
        }
    };
    ports.iter().map(one).collect::<Vec<_>>().join(",")
}

#[test]
fn golden_allow_scopes() {
    for case in load::<Vec<Case<Vec<PortScope>>>>("allow_scopes") {
        let actual = match normalize_scopes(&case.input) {
            Ok(ports) => {
                let (flags, count, scopes) = scope_fields(&ports);
                let scopes: Vec<Value> = scopes
                    .iter()
                    .take(count as usize)
                    .map(|scope| json!({ "lo": scope.lo, "hi": scope.hi, "proto": scope.proto }))
                    .collect();
                assert_eq!(scopes_of(flags, count, &scope_fields(&ports).2), ports);
                json!({ "normalized": ports, "key": scope_text(&ports), "flags": flags, "scopes": scopes })
            }
            Err(finding) => json!({ "error": finding.detail }),
        };
        case.check(&actual);
    }
}

#[test]
fn golden_prefixes() {
    let spelled = |prefix: &IpPrefix| format!("{}/{}", prefix.address(), prefix.length());
    for case in load::<Vec<Case<String>>>("prefixes") {
        let actual = match IpPrefix::cover(&case.input) {
            Ok(prefixes) => {
                for prefix in &prefixes {
                    let back = match TrieKey::from(*prefix) {
                        TrieKey::V4(key) => prefix_of_v4(&key),
                        TrieKey::V6(key) => prefix_of_v6(&key),
                    };
                    assert_eq!(back, Some(*prefix));
                    if let Some(key) = egress_hash_key(*prefix) {
                        assert_eq!(egress_hash_prefix(&key), Some(*prefix));
                    }
                }
                json!({
                    "prefixes": prefixes.iter().map(spelled).collect::<Vec<_>>(),
                    "keys": prefixes.iter().map(ToString::to_string).collect::<Vec<_>>(),
                })
            }
            Err(error) => json!({ "error": error.to_string() }),
        };
        case.check(&actual);
    }
}

#[test]
fn a_value_with_only_unknown_protocols_does_not_read_as_every_port() {
    let (flags, count, mut scopes) = scope_fields(&[PortScope {
        proto: "tcp".to_owned(),
        from: 22,
        to: 22,
    }]);
    scopes[0].proto = 1;
    assert_eq!(scopes_of(flags, count, &scopes)[0].proto, "none");
}

#[test]
fn a_country_is_keyed_by_its_letters() {
    let code: CountryCode = "ID".parse().unwrap();
    assert_eq!(country_key(code), 0x4944);
    assert_eq!(country_of_key(0x4944), Some(code));
    assert_eq!(country_of_key(0), None);
}
