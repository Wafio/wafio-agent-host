//! The settings of one run from flags, environment and defaults. Nothing else reads the environment.
//!
//! An unset variable and an empty one are the same, and an empty text flag falls back to its variable.

#[cfg(test)]
mod tests;
mod texts;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, anyhow, bail};
use wafio_host_bpf::{MapScale, XdpMode};
use wafio_host_brand::{
    bpf_pin_dir, config_dir, env_key, firewall_state_fallback_file, firewall_state_file,
    firewall_state_shared_file, host_agent_env_file, security_data_dir,
};
use wafio_host_bundle::LastGoodPaths;
use wafio_host_control::{StreamSettings, TlsFiles};
use wafio_host_enrich::{KubernetesApi, SocketList};
use wafio_host_geo::fetch::{DB_IP_URL, MAXMIND_URL, Month, Profile, Request};
use wafio_host_protect::{ProtectFlags, ProtectSettings, ProtectValues};

use crate::cli::{Values, parse_bool};
use texts::Texts;

/// Set by the release build.
pub(crate) const VERSION: &str = match option_env!("WAFIO_AGENT_VERSION") {
    Some(version) => version,
    None => "dev",
};

const DEFAULT_LISTEN: &str = "127.0.0.1:18089";
const JAIL_TOKEN_NAME: &str = "host-agent-jail.token";
const KUBERNETES_TOKEN: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const KUBERNETES_CA: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

pub(crate) type Env<'a> = &'a dyn Fn(&str) -> String;

pub(crate) fn process_env(name: &str) -> String {
    std::env::var_os(name)
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// What the machine says about itself.
#[derive(Debug)]
pub(crate) struct Machine {
    pub(crate) hostname: String,
    pub(crate) in_kubernetes: bool,
}

impl Machine {
    pub(crate) fn read() -> Self {
        Self {
            hostname: rustix::system::uname()
                .nodename()
                .to_string_lossy()
                .into_owned(),
            in_kubernetes: Path::new(KUBERNETES_TOKEN).exists(),
        }
    }
}

/// What one run was asked to do, with every default and fallback applied.
#[derive(Debug)]
#[cfg_attr(not(test), expect(dead_code, reason = "the run does not read it yet"))]
pub(crate) struct Settings {
    pub(crate) firewall: bool,
    pub(crate) interface: String,
    pub(crate) xdp_object: PathBuf,
    pub(crate) tc_object: PathBuf,
    pub(crate) xdp_mode: XdpMode,
    pub(crate) trace: bool,
    pub(crate) trace_object: PathBuf,
    pub(crate) pin_dir: PathBuf,
    pub(crate) map_scale: MapScale,
    pub(crate) lsm_deny: bool,
    pub(crate) protect: ProtectSettings,
    /// `None` when `--listen` is empty.
    pub(crate) local_api: Option<LocalApi>,
    /// The gRPC stream; `None` unless the server and all three mTLS files are set.
    pub(crate) control: Option<StreamSettings>,
    /// The port of `control`; 0 without one.
    pub(crate) control_plane_port: u16,
    pub(crate) geoip_db: Option<PathBuf>,
    pub(crate) security_data_dir: PathBuf,
    /// Data files the operator placed outside `security_data_dir`.
    pub(crate) component_paths: BTreeMap<String, PathBuf>,
    pub(crate) firewall_state: LastGoodPaths,
    pub(crate) containers: SocketList,
    /// Not checked yet: the metrics listener refuses what is not loopback.
    pub(crate) metrics_address: Option<String>,
    /// To log before the run starts.
    pub(crate) warnings: Vec<&'static str>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LocalApi {
    pub(crate) address: String,
    pub(crate) token_file: PathBuf,
    pub(crate) token_group: Option<String>,
    /// Where the token that only pushes jail entries goes, and who reads it. `None` without a group.
    pub(crate) jail_token: Option<(PathBuf, String)>,
}

impl Settings {
    /// The first refused setting ends it, in the order the Go agent checked them.
    pub(crate) fn resolve(flags: &Values, env: Env<'_>, machine: &Machine) -> Result<Self> {
        let protect = protect(flags, env).context("invalid protected-process configuration")?;
        let map_scale = map_scale(flags, env)?;
        let lsm_deny = switch_or(flags, "lsm-deny", env, env_key!("LSM_DENY"))?;
        // Checked as before, though the push it restricted is gone.
        switch_or(
            flags,
            "server-require-https",
            env,
            env_key!("SERVER_REQUIRE_HTTPS"),
        )?;
        let firewall = flags.switch("ebpf").unwrap_or(true);
        let trace = flags.switch("trace").unwrap_or(false);
        if !firewall && !trace {
            bail!("neither --ebpf nor --trace is enabled; nothing to do");
        }
        let text = |name, default| flags.text(name).unwrap_or(default).to_owned();
        let texts = Texts::read(flags, env);
        let control = control(&texts, env, &machine.hostname);
        let geoip_flag = text("geoip-db", "");
        let (security_data_dir, component_paths) = security_data(&geoip_flag);
        Ok(Self {
            firewall,
            interface: text("interface", "eth0"),
            xdp_object: text("xdp-obj", concat!(config_dir!(), "/ebpf/wafio_xdp.o")).into(),
            tc_object: text("tc-obj", concat!(config_dir!(), "/ebpf/wafio_tc.o")).into(),
            xdp_mode: xdp_mode(&text("xdp-mode", "auto")),
            trace,
            trace_object: text("trace-obj", concat!(config_dir!(), "/ebpf/wafio_trace.o")).into(),
            pin_dir: text("pin-path", bpf_pin_dir!()).into(),
            map_scale,
            lsm_deny,
            protect,
            local_api: local_api(&text("listen", DEFAULT_LISTEN), &texts),
            control_plane_port: control.as_ref().map_or(0, |control| port(&control.server)),
            control,
            geoip_db: geoip_db(&geoip_flag, env),
            security_data_dir,
            component_paths,
            firewall_state: firewall_state(env),
            containers: containers(env, machine.in_kubernetes),
            metrics_address: non_empty(env(env_key!("METRICS_ADDR"))),
            warnings: texts.warnings(),
        })
    }
}

fn non_empty(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

/// The flag when it was given, else a variable that is not blank.
fn switch_or(flags: &Values, name: &str, env: Env<'_>, variable: &str) -> Result<bool> {
    if let Some(on) = flags.switch(name) {
        return Ok(on);
    }
    let value = env(variable);
    match value.trim() {
        "" => Ok(false),
        value => parse_bool(value).ok_or_else(|| anyhow!("{variable}: invalid boolean {value:?}")),
    }
}

fn protect(flags: &Values, env: Env<'_>) -> Result<ProtectSettings> {
    let flags = ProtectFlags {
        names: flags.list("protected-processes"),
        exe_paths: flags.list("protected-exe-paths"),
        replace_defaults: flags.switch("protected-replace-defaults"),
    };
    let values = ProtectValues {
        names: non_empty(env(env_key!("PROTECTED_PROCESSES"))),
        exe_paths: non_empty(env(env_key!("PROTECTED_EXE_PATHS"))),
        replace_defaults: non_empty(env(env_key!("PROTECTED_REPLACE_DEFAULTS"))),
    };
    Ok(ProtectSettings::resolve(flags, values)?)
}

fn map_scale(flags: &Values, env: Env<'_>) -> Result<MapScale> {
    let variable = env_key!("EBPF_MAP_SCALE");
    let setting = match flags.text("ebpf-map-scale") {
        Some(given) => given.to_owned(),
        None => env(variable).trim().to_owned(),
    };
    setting
        .parse()
        .map_err(|error| anyhow!("invalid --ebpf-map-scale {setting:?} (or {variable}): {error}"))
}

fn xdp_mode(name: &str) -> XdpMode {
    [
        ("skb", XdpMode::Generic),
        ("driver", XdpMode::Driver),
        ("hw", XdpMode::Offload),
    ]
    .into_iter()
    .find(|(known, _)| name.eq_ignore_ascii_case(known))
    .map_or(XdpMode::Auto, |(_, mode)| mode)
}

fn local_api(listen: &str, texts: &Texts) -> Option<LocalApi> {
    let address = listen.trim();
    if address.is_empty() {
        return None;
    }
    let token_file = PathBuf::from(&texts.token_file);
    let jail_token = [&texts.jail_token_group, &texts.token_group]
        .into_iter()
        .map(|group| group.trim())
        .find(|group| !group.is_empty())
        .map(|group| (token_file.with_file_name(JAIL_TOKEN_NAME), group.to_owned()));
    Some(LocalApi {
        address: address.to_owned(),
        token_group: non_empty(texts.token_group.clone()),
        token_file,
        jail_token,
    })
}

fn control(texts: &Texts, env: Env<'_>, hostname: &str) -> Option<StreamSettings> {
    if !texts.grpc_configured() {
        return None;
    }
    let agent_name = non_empty(texts.agent_name.clone())
        .or_else(|| non_empty(env("HOSTNAME")))
        .unwrap_or_else(|| format!("{hostname}@ebpf"));
    Some(StreamSettings {
        server: texts.grpc_server.clone(),
        server_name: non_empty(texts.grpc_server_name.clone()),
        tls: TlsFiles {
            cert: (&texts.grpc_client_cert).into(),
            key: (&texts.grpc_client_key).into(),
            ca: (&texts.grpc_ca_cert).into(),
        },
        agent_name,
        hostname: hostname.to_owned(),
        host_key: texts.host_key.clone(),
        version: VERSION,
    })
}

/// 0 when the address has none; the stream then reports the address itself.
fn port(server: &str) -> u16 {
    server
        .trim()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .unwrap_or(0)
}

fn geoip_db(flag: &str, env: Env<'_>) -> Option<PathBuf> {
    [
        flag.to_owned(),
        env(env_key!("GEO_COUNTRY_DB_PATH")),
        env(env_key!("GEOIP_DB_PATH")),
    ]
    .iter()
    .map(|path| path.trim())
    .find(|path| !path.is_empty())
    .map(PathBuf::from)
}

/// An explicit database says where the security data is: two levels above it.
fn security_data(geoip_flag: &str) -> (PathBuf, BTreeMap<String, PathBuf>) {
    if geoip_flag.is_empty() {
        return (security_data_dir!().into(), BTreeMap::new());
    }
    let parent = |path: &Path| match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
        None if path.has_root() => path.to_owned(),
        _ => PathBuf::from("."),
    };
    let directory = parent(&parent(Path::new(geoip_flag)));
    let paths = BTreeMap::from([("geoip-country".to_owned(), PathBuf::from(geoip_flag))]);
    (directory, paths)
}

fn firewall_state(env: Env<'_>) -> LastGoodPaths {
    match env(env_key!("FIREWALL_STATE_FILE")).trim() {
        "" => LastGoodPaths {
            state: firewall_state_file!().into(),
            fallback: Some(firewall_state_fallback_file!().into()),
            shared: Some(firewall_state_shared_file!().into()),
        },
        only => LastGoodPaths {
            state: only.into(),
            fallback: None,
            shared: None,
        },
    }
}

fn containers(env: Env<'_>, in_kubernetes: bool) -> SocketList {
    SocketList {
        docker: SocketList::docker_candidates(
            Some(&env(env_key!("CONTAINER_SOCKET"))),
            Some(&env("XDG_RUNTIME_DIR")),
        ),
        kubernetes: in_kubernetes.then(|| KubernetesApi {
            host: env("KUBERNETES_SERVICE_HOST"),
            port: env("KUBERNETES_SERVICE_PORT"),
            token: KUBERNETES_TOKEN.into(),
            ca: KUBERNETES_CA.into(),
        }),
    }
}

/// What `fetch-data` was asked for.
pub(crate) struct FetchSettings {
    pub(crate) request: Request,
    /// The directory as given, for the printed lines.
    pub(crate) dir: String,
}

pub(crate) fn fetch(flags: &Values, env: Env<'_>, today: Month) -> Result<FetchSettings> {
    let own = "host-agent";
    let component = "geoip-country";
    let profile = flags.text("profile").unwrap_or(own).trim();
    if !profile.is_empty() && profile != own {
        bail!(
            "profile {profile:?} is not available on the host agent (only {own:?}; the WAF set is wafio-waf-agent \
             fetch-data)"
        );
    }
    let only = flags.text("only").unwrap_or_default();
    let unknown = only
        .split(',')
        .map(|name| name.trim().to_lowercase())
        .find(|name| !["", component, "geoip"].contains(&name.as_str()));
    if let Some(name) = unknown {
        bail!("component {name:?} is not available on the host agent (only {component})");
    }
    let dir = flags.text("dir").unwrap_or(security_data_dir!());
    let either = |upper: &str, lower: &str| non_empty(env(upper)).or_else(|| non_empty(env(lower)));
    let key = flags.text("maxmind-key").unwrap_or_default().to_owned();
    Ok(FetchSettings {
        dir: dir.to_owned(),
        request: Request {
            dir: dir.into(),
            profile: Profile::HostAgent,
            only: non_empty(only.to_owned()),
            force: flags.switch("force").unwrap_or(false),
            maxmind_key: non_empty(key).or_else(|| non_empty(env(env_key!("MAXMIND_LICENSE_KEY")))),
            db_ip_url: DB_IP_URL.to_owned(),
            maxmind_url: MAXMIND_URL.to_owned(),
            today,
            proxy: either("HTTPS_PROXY", "https_proxy"),
            no_proxy: either("NO_PROXY", "no_proxy"),
        },
    })
}

/// The environment file that `lsm` reads and writes.
pub(crate) fn lsm_env_file(flags: &Values) -> PathBuf {
    flags
        .text("env-file")
        .unwrap_or(host_agent_env_file!())
        .into()
}

/// Where `lsm` looks for `update-grub`.
pub(crate) fn search_path(env: Env<'_>) -> Vec<PathBuf> {
    std::env::split_paths(&env("PATH"))
        .filter(|directory| directory.is_absolute())
        .collect()
}

/// The zone of the log timestamps, chosen as Go does; `None` is UTC.
pub(crate) fn zone_file() -> Option<PathBuf> {
    let Some(zone) = std::env::var_os("TZ") else {
        return Some("/etc/localtime".into());
    };
    let zone = zone.to_string_lossy();
    let zone = zone.strip_prefix(':').unwrap_or(&zone);
    match zone {
        "" | "UTC" => None,
        _ => Some(Path::new("/usr/share/zoneinfo").join(zone)),
    }
}
