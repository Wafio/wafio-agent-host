use super::*;
use crate::adapters::fakes;

#[test]
fn a_missing_or_broken_country_database_is_named_in_the_log() {
    let (none, line) = open_countries(None);
    assert!(none.is_none());
    assert!(
        line.contains("disabled: no MaxMind DB configured"),
        "{line}"
    );

    let dir = tempfile::tempdir().unwrap();
    let broken = dir.path().join("country.mmdb");
    std::fs::write(&broken, "not a database").unwrap();
    for path in [broken, dir.path().join("missing.mmdb")] {
        let (none, line) = open_countries(Some(&path));
        assert!(none.is_none());
        let start = format!(
            "eBPF GeoIP enricher disabled: cannot open {}: ",
            path.display()
        );
        assert!(line.starts_with(&start), "{line}");
    }
}

#[test]
fn an_object_that_is_not_there_fails_the_start_with_its_path() {
    let plan = FirewallPlan {
        xdp_object: "/nonexistent/wafio_xdp.o".into(),
        tc_object: "/nonexistent/wafio_tc.o".into(),
        settings: Settings {
            interface: "lo".into(),
            xdp_mode: wafio_host_bpf::XdpMode::Auto,
            pin_dir: "/sys/fs/bpf/wafio".into(),
            sizes: fakes::sizes(),
            control_plane_port: 0,
        },
        country_database: None,
    };
    let error = start(plan).err().unwrap();
    assert!(error.to_string().contains("/nonexistent/wafio_"), "{error}");
}
