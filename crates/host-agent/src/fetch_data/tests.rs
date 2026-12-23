use std::path::Path;

use wafio_host_geo::fetch::Profile;

use super::*;

/// A download from a port that nothing listens on.
fn settings(dir: &Path, force: bool) -> FetchSettings {
    FetchSettings {
        dir: dir.to_str().unwrap().to_owned(),
        request: Request {
            dir: dir.to_owned(),
            profile: Profile::HostAgent,
            only: None,
            force,
            maxmind_key: None,
            db_ip_url: "http://127.0.0.1:1/%s-%s".to_owned(),
            maxmind_url: "http://127.0.0.1:1/%s-%s".to_owned(),
            today: Month {
                year: 2026,
                month: 3,
            },
            proxy: None,
            no_proxy: None,
        },
    }
}

fn fetched(settings: &FetchSettings) -> (Result<()>, String, String) {
    let (mut out, mut errors) = (Vec::new(), Vec::new());
    let result = run(settings, &mut out, &mut errors);
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (result, text(out), text(errors))
}

#[test]
fn a_database_that_is_there_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("geoip")).unwrap();
    fs::write(dir.path().join("geoip/country.mmdb"), "old").unwrap();
    let (result, out, errors) = fetched(&settings(dir.path(), false));
    result.unwrap();
    assert!(errors.is_empty());
    let rule = "─".repeat(52);
    let shown = dir.path().display();
    let start = format!(
        "WAFio Host Agent — Security Data Fetcher\n{rule}\n  GeoIP provider : DB-IP (free, no key)\n  Output dir     : \
         {shown}\n  Profile        : host-agent → geoip-country\n\n  ✓ country.mmdb — already exists (use --force \
         to re-download)\n\n{rule}\n✅  All security data ready ("
    );
    assert!(out.starts_with(&start), "{out}");
    let end = format!(
        ")\n\nHost agent startup flag for this machine:\n  --geoip-db  {shown}/geoip/country.mmdb\n"
    );
    assert!(out.ends_with(&end), "{out}");
}

#[test]
fn a_failed_download_ends_the_command_with_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let (result, out, errors) = fetched(&settings(dir.path(), false));
    assert_eq!(result.unwrap_err().to_string(), "1 component(s) failed");
    assert!(
        out.contains("  ↓ country.mmdb ...\n  ✗ country.mmdb: "),
        "{out}"
    );
    assert!(out.contains("⚠️   Completed with 1 error(s) ("), "{out}");
    assert!(
        errors.starts_with("  ERROR [geoip/country.mmdb]: "),
        "{errors}"
    );
}

#[test]
fn sizes_and_durations_read_as_in_go() {
    assert_eq!(size(1023), "1023 B");
    assert_eq!(size(1536), "1.5 KB");
    assert_eq!(size(8 << 20), "8.0 MB");
    let shown = |micros| duration(Duration::from_micros(micros));
    assert_eq!(shown(499), "0s");
    assert_eq!(shown(532_400), "532ms");
    assert_eq!(shown(1_500_000), "1.5s");
    assert_eq!(shown(2_000_000), "2s");
    assert_eq!(shown(62_345_000), "1m2.345s");
    assert_eq!(shown(3_600_000_000), "1h0m0s");
}
