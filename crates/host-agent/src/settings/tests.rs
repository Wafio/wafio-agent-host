use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{Case, assert_matches, load};

use super::*;
use crate::{
    cli::{self, Command, LsmAction, Node},
    metrics,
};

#[derive(Deserialize)]
struct CommandLine {
    args: Vec<String>,
    env: BTreeMap<String, String>,
}

fn machine() -> Machine {
    Machine {
        hostname: "host".into(),
        in_kubernetes: false,
    }
}

fn lookup(env: &BTreeMap<String, String>) -> impl Fn(&str) -> String {
    |name| env.get(name).cloned().unwrap_or_default()
}

/// The settings under the names of the golden file.
fn view(settings: &Settings, texts: &Texts, geoip_flag: &str) -> Value {
    let paths: Vec<_> = settings.protect.exe_paths.iter().collect();
    json!({
        "listen": settings.local_api.as_ref().map_or("", |api| &api.address),
        "ebpf": settings.firewall,
        "interface": settings.interface,
        "xdp_obj": settings.xdp_object,
        "tc_obj": settings.tc_object,
        "pin_path": settings.pin_dir,
        "xdp_mode": format!("{:?}", settings.xdp_mode),
        "map_scale": format!("{:?}", settings.map_scale),
        "trace": settings.trace,
        "trace_obj": settings.trace_object,
        "lsm_deny": settings.lsm_deny,
        "protected_processes": settings.protect.names,
        "protected_exe_paths": paths,
        "protected_replace_defaults": settings.protect.replace_defaults,
        "server_url": texts.server_url,
        "host_key": texts.host_key,
        "agent_api_key": texts.agent_api_key,
        "agent_name": texts.agent_name,
        "geoip_db": geoip_flag,
        "grpc_server": texts.grpc_server,
        "grpc_server_name": texts.grpc_server_name,
        "grpc_client_cert": texts.grpc_client_cert,
        "grpc_client_key": texts.grpc_client_key,
        "grpc_ca_cert": texts.grpc_ca_cert,
        "local_api_token_file": texts.token_file,
        "local_api_token_group": texts.token_group,
    })
}

/// What `main` does with a command line, up to the point where it would start something.
fn outcome(input: &CommandLine) -> Value {
    let env = lookup(&input.env);
    let line = cli::parse(input.args.clone());
    let mut stderr: String = line
        .notices
        .iter()
        .map(|line| format!("{line}\n"))
        .collect();
    let (mut exit, mut stdout, mut resolved) = (0, String::new(), Value::Null);
    let refused = match line.command {
        Err(refusal) => Some(refusal.report()),
        Ok(Command::Help(node)) => {
            stdout = node.help().to_owned();
            None
        }
        Ok(Command::UnknownHelpTopic(words)) => {
            stderr += &Command::unknown_topic_report(&words);
            None
        }
        Ok(Command::Run(flags)) => Settings::resolve(&flags, &env, &machine())
            .and_then(|settings| {
                if let Some(address) = &settings.metrics_address {
                    metrics::check_address(address)?;
                }
                let geoip_flag = flags.text("geoip-db").unwrap_or_default();
                resolved = view(&settings, &Texts::read(&flags, &env), geoip_flag);
                Ok(())
            })
            .err()
            .map(|error| Node::Root.error_report(&format!("{error:#}"))),
        Ok(Command::FetchData(flags)) => {
            let month = Month {
                year: 2026,
                month: 1,
            };
            let error = fetch(&flags, &env, month)
                .err()
                .expect("a golden case must not download");
            Some(Node::FetchData.error_report(&format!("{error:#}")))
        }
        Ok(Command::Lsm(..)) => panic!("a golden case must not touch the host"),
    };
    if let Some(report) = refused {
        exit = 1;
        stderr += &report;
    }
    for (node, path) in [
        (Node::Root, ""),
        (Node::FetchData, " fetch-data"),
        (Node::Lsm, " lsm"),
        (Node::Action(LsmAction::Enable), " lsm enable"),
        (Node::Action(LsmAction::Status), " lsm status"),
    ] {
        stderr = stderr.replace(
            node.usage(),
            &format!("<usage of wafio-host-agent{path}>\n"),
        );
    }
    json!({ "exit": exit, "stdout": stdout, "stderr": stderr, "settings": resolved })
}

#[test]
fn every_command_line_gives_what_it_gave_in_go() {
    for case in load::<Vec<Case<CommandLine>>>("command_line") {
        let mut expected = case.expected().clone();
        if let Some(settings) = expected["settings"].as_object_mut() {
            // Go kept the text; the mode and the scale are read from it.
            let text = |value: &Value| value.as_str().unwrap().to_owned();
            let mode = xdp_mode(&text(&settings["xdp_mode"]));
            let scale: MapScale = text(&settings["map_scale"]).parse().unwrap();
            settings.insert("xdp_mode".into(), format!("{mode:?}").into());
            settings.insert("map_scale".into(), format!("{scale:?}").into());
        }
        assert_matches(&case.name, &expected, &outcome(&case.input));
    }
}

#[derive(Deserialize)]
struct Derived {
    flag: String,
    env: Option<BTreeMap<String, String>>,
}

#[test]
fn derived_settings_match_go() {
    for case in load::<Vec<Case<Derived>>>("derived_settings") {
        let env = case.input.env.clone().unwrap_or_default();
        let env = lookup(&env);
        let flag = &case.input.flag;
        let name = case.name.as_str();
        if name.starts_with("geoip") {
            case.check(&geoip_db(flag, &env).unwrap_or_default());
        } else if name.starts_with("xdp-mode") {
            let mode = match xdp_mode(flag) {
                XdpMode::Auto => "auto",
                XdpMode::Generic => "skb",
                XdpMode::Driver => "driver",
                XdpMode::Offload => "hw",
            };
            case.check(&mode);
        } else if name.starts_with("firewall state") {
            let paths = firewall_state(&env);
            let paths: Vec<_> = std::iter::once(paths.state)
                .chain(paths.fallback)
                .chain(paths.shared)
                .collect();
            case.check(&paths);
        } else if name.starts_with("container sockets") {
            case.check(&containers(&env, false).docker);
        } else {
            let texts = Texts {
                grpc_server: flag.clone(),
                agent_api_key: env("WAFIO_AGENT_API_KEY"),
                ..Texts::default()
            };
            case.check(&texts.warnings());
        }
    }
}

fn resolve(args: &[&str], env: &[(&str, &str)], machine: &Machine) -> Settings {
    let args = args.iter().map(|&arg| arg.to_owned()).collect();
    let Ok(Command::Run(flags)) = cli::parse(args).command else {
        panic!("not a run");
    };
    let env: BTreeMap<String, String> = env
        .iter()
        .map(|&(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    Settings::resolve(&flags, &lookup(&env), machine).unwrap()
}

const GRPC: [&str; 8] = [
    "--grpc-server",
    "cp.example:9443",
    "--grpc-client-cert=/c.crt",
    "--grpc-client-key=/c.key",
    "--grpc-ca-cert=/ca.crt",
    "--host-key=wafh_secret",
    "--listen",
    "127.0.0.1:18089",
];

#[test]
fn a_complete_grpc_setup_gives_the_stream() {
    let settings = resolve(&GRPC, &[], &machine());
    let control = settings.control.as_ref().unwrap();
    assert_eq!(control.server, "cp.example:9443");
    assert_eq!(control.server_name, None);
    assert_eq!(control.tls.key, Path::new("/c.key"));
    assert_eq!(
        (control.agent_name.as_str(), control.hostname.as_str()),
        ("host@ebpf", "host")
    );
    assert_eq!(control.host_key, "wafh_secret");
    assert_eq!(settings.control_plane_port, 9443);
    assert!(settings.warnings.is_empty());
    assert!(!format!("{settings:?}").contains("wafh_secret"));

    let named = resolve(&GRPC, &[("HOSTNAME", "web-1")], &machine());
    assert_eq!(named.control.unwrap().agent_name, "web-1");

    let without = resolve(&GRPC[..4], &[], &machine());
    assert!(without.control.is_none());
    assert_eq!(without.control_plane_port, 0);
    assert_eq!(
        without.firewall_state.state,
        Path::new("/var/lib/wafio-host-agent/firewall-last-good.json")
    );
}

#[test]
fn a_server_url_without_grpc_draws_the_warnings() {
    let url = [("WAFIO_SERVER_URL", "https://cp.example")];
    let settings = resolve(&[], &url, &machine());
    assert_eq!(settings.warnings.len(), 1);
    assert!(settings.warnings[0].contains("no longer pushed over HTTP"));

    let key = [url[0], ("WAFIO_AGENT_API_KEY", "old")];
    let settings = resolve(&[], &key, &machine());
    assert!(settings.warnings[0].starts_with("WARNING: only the retired agent API key is set"));
    assert!(resolve(&GRPC, &url, &machine()).warnings.is_empty());
}

#[test]
fn the_local_api_takes_both_token_groups_and_is_off_without_an_address() {
    let env = [("WAFIO_LOCAL_API_JAIL_TOKEN_GROUP", "jail")];
    let args = ["--local-api-token-group=waf"];
    let api = resolve(&args, &env, &machine()).local_api.unwrap();
    assert_eq!(api.token_group.as_deref(), Some("waf"));
    assert_eq!(api.jail_token_group.as_deref(), Some("jail"));
    let off = resolve(&["--listen", " "], &env, &machine());
    assert!(off.local_api.is_none());
}

#[test]
fn a_require_https_value_nobody_reads_does_not_stop_the_start() {
    let bad = [("WAFIO_SERVER_REQUIRE_HTTPS", "yes please")];
    let settings = resolve(&[], &bad, &machine());
    assert_eq!(settings.warnings.len(), 1);
    assert!(settings.warnings[0].contains("WAFIO_SERVER_REQUIRE_HTTPS is not a boolean"));
    let fine = [("WAFIO_SERVER_REQUIRE_HTTPS", "true")];
    assert!(resolve(&[], &fine, &machine()).warnings.is_empty());
}

#[test]
fn a_proxy_for_the_control_plane_is_said_to_be_unused() {
    for name in ["HTTPS_PROXY", "https_proxy"] {
        let proxy = [(name, "http://proxy:3128")];
        let warnings = resolve(&GRPC, &proxy, &machine()).warnings;
        assert_eq!(warnings.len(), 1, "{name}");
        assert!(warnings[0].contains("not through the proxy"), "{name}");
        // Without a control plane there is nothing it would have carried.
        assert!(resolve(&[], &proxy, &machine()).warnings.is_empty());
    }
}

#[test]
fn an_explicit_database_places_the_security_data() {
    let configured = |flag: &str| resolve(&["--geoip-db", flag], &[], &machine());
    let settings = configured("/data/geoip/country.mmdb");
    assert_eq!(settings.security_data_dir, Path::new("/data"));
    assert_eq!(
        settings.component_paths["geoip-country"],
        Path::new("/data/geoip/country.mmdb")
    );
    assert_eq!(configured("country.mmdb").security_data_dir, Path::new("."));
    assert_eq!(configured("/c.mmdb").security_data_dir, Path::new("/"));

    let from_variable = resolve(&[], &[("WAFIO_GEOIP_DB_PATH", "/b")], &machine());
    assert_eq!(from_variable.geoip_db.as_deref(), Some(Path::new("/b")));
    assert!(from_variable.component_paths.is_empty());
    assert_eq!(
        from_variable.security_data_dir,
        Path::new("/etc/wafio/security-data")
    );
}

#[test]
fn a_pod_is_asked_about_its_containers() {
    let pod = Machine {
        in_kubernetes: true,
        ..machine()
    };
    let env = [
        ("KUBERNETES_SERVICE_HOST", "10.0.0.1"),
        ("KUBERNETES_SERVICE_PORT", "443"),
    ];
    let api = resolve(&[], &env, &pod).containers.kubernetes.unwrap();
    assert_eq!((api.host.as_str(), api.port.as_str()), ("10.0.0.1", "443"));
    assert!(
        resolve(&[], &env, &machine())
            .containers
            .kubernetes
            .is_none()
    );
}

#[test]
fn fetch_data_reads_its_key_and_proxy() {
    let month = Month {
        year: 2026,
        month: 3,
    };
    let env = BTreeMap::from([
        (
            "WAFIO_MAXMIND_LICENSE_KEY".to_owned(),
            "from-env".to_owned(),
        ),
        ("https_proxy".to_owned(), "proxy:3128".to_owned()),
        ("NO_PROXY".to_owned(), "example".to_owned()),
    ]);
    let request = |args: &[&str]| {
        let args = args.iter().map(|&arg| arg.to_owned()).collect();
        let Ok(Command::FetchData(flags)) = cli::parse(args).command else {
            panic!("not fetch-data");
        };
        fetch(&flags, &lookup(&env), month).unwrap().request
    };
    let plain = request(&["fetch-data", "--only", "GeoIP"]);
    assert_eq!(plain.maxmind_key.as_deref(), Some("from-env"));
    assert_eq!(plain.proxy.as_deref(), Some("proxy:3128"));
    assert_eq!(plain.no_proxy.as_deref(), Some("example"));
    assert_eq!(plain.only.as_deref(), Some("GeoIP"));
    assert_eq!(plain.dir, Path::new("/etc/wafio/security-data"));
    let given = request(&["fetch-data", "--maxmind-key=flag", "--force", "--dir", "/d"]);
    assert_eq!(given.maxmind_key.as_deref(), Some("flag"));
    assert!(given.force && given.only.is_none());
}
