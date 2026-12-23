//! Names the pods of the cluster, with the service account of the agent's own pod. Outside a cluster nothing runs.

use std::{collections::HashMap, fs, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::Empty;
use hyper::{
    Request,
    header::{AUTHORIZATION, HOST},
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use serde::Deserialize;
use tokio::time::{sleep, timeout};

use crate::{
    KubernetesApi, containers::Shared, error::Error, http, index::short_id, json::null_as_default,
};

/// The pause between two pod lists.
const LIST_INTERVAL: Duration = Duration::from_secs(10);
const RETRY_INTERVAL: Duration = Duration::from_secs(5);
const LIST_TIMEOUT: Duration = Duration::from_secs(30);
/// The list comes in pages, so that a large cluster does not outgrow the cap on one answer.
const FIRST_PAGE: &str = "/api/v1/pods?limit=500";
/// Far above 500 pods.
const MAX_PAGE: usize = 32 << 20;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Pod {
    pub(crate) name: Box<str>,
    pub(crate) namespace: Box<str>,
    pub(crate) service_account: Box<str>,
}

/// By the runtime's container id and by its first 12 characters.
pub(crate) type Pods = HashMap<Box<str>, Arc<Pod>>;

pub(crate) fn find<'a>(pods: &'a Pods, id: &str) -> Option<&'a Pod> {
    let short = short_id(id)?;
    pods.get(id).or_else(|| pods.get(short)).map(Arc::as_ref)
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct PodList {
    #[serde(deserialize_with = "null_as_default")]
    metadata: ListMetadata,
    #[serde(deserialize_with = "null_as_default")]
    items: Vec<Item>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ListMetadata {
    /// The token of the next page, empty on the last one.
    #[serde(rename = "continue", deserialize_with = "null_as_default")]
    next: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Item {
    #[serde(deserialize_with = "null_as_default")]
    metadata: Metadata,
    #[serde(deserialize_with = "null_as_default")]
    spec: Spec,
    #[serde(deserialize_with = "null_as_default")]
    status: Status,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Metadata {
    name: Box<str>,
    namespace: Box<str>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Spec {
    service_account_name: Box<str>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Status {
    #[serde(deserialize_with = "null_as_default")]
    container_statuses: Vec<ContainerStatus>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ContainerStatus {
    /// `containerd://<id>`; the scheme names the runtime.
    #[serde(rename = "containerID")]
    container_id: String,
}

/// The pods of one page, and the token of the next.
fn parse(body: &[u8]) -> Result<(Pods, String), serde_json::Error> {
    let list: PodList = serde_json::from_slice(body)?;
    let mut pods = Pods::new();
    for item in list.items {
        let pod = Arc::new(Pod {
            name: item.metadata.name,
            namespace: item.metadata.namespace,
            service_account: item.spec.service_account_name,
        });
        for status in item.status.container_statuses {
            let raw = status.container_id.as_str();
            let id = raw.split_once("://").map_or(raw, |(_, id)| id);
            if let Some(short) = short_id(id) {
                pods.insert(id.into(), pod.clone());
                pods.insert(short.into(), pod.clone());
            }
        }
    }
    Ok((pods, list.metadata.next))
}

fn query_value(text: &str) -> String {
    let encoded = |byte: u8| match byte {
        b'-' | b'.' | b'_' | b'~' => char::from(byte).to_string(),
        _ if byte.is_ascii_alphanumeric() => char::from(byte).to_string(),
        _ => format!("%{byte:02X}"),
    };
    text.bytes().map(encoded).collect()
}

/// Read for every request: the kubelet replaces the token before it expires.
fn credentials(api: &KubernetesApi) -> Result<(String, RootCertStore), Error> {
    let token = fs::read_to_string(&api.token)?.trim().to_owned();
    let pem = fs::read(&api.ca)?;
    let mut roots = RootCertStore::empty();
    let certificates = CertificateDer::pem_slice_iter(&pem).filter_map(Result::ok);
    let (added, _) = roots.add_parsable_certificates(certificates);
    if token.is_empty() || added == 0 {
        return Err(Error::Credentials);
    }
    Ok((token, roots))
}

/// Every pod the service account may see; a role bound to the node sees the node's.
async fn list(api: &KubernetesApi) -> Result<Pods, Error> {
    let (token, roots) = credentials(api)?;
    let (host, port) = match api.host.as_str() {
        "" => ("kubernetes.default.svc", "443"),
        host => (host, api.port.as_str()),
    };
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let pages = async {
        let mut pods = Pods::new();
        let mut path = FIRST_PAGE.to_owned();
        loop {
            let request = Request::get(path)
                .header(HOST, &authority)
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Empty::<Bytes>::new())?;
            // shortcut: a connection for each page; reuse one if the handshakes show on the API server.
            let stream = http::tls(&authority, host, roots.clone()).await?;
            let response = http::send(stream, request).await?;
            let (page, next) = parse(&response.body("k8s api", MAX_PAGE).await?)?;
            pods.extend(page);
            if next.is_empty() {
                return Ok(pods);
            }
            path = format!("{FIRST_PAGE}&continue={}", query_value(&next));
        }
    };
    timeout(LIST_TIMEOUT, pages).await?
}

/// Returns at once when the pod has no service account files.
pub(crate) async fn watch(shared: &Shared, api: &KubernetesApi) {
    if credentials(api).is_err() {
        return;
    }
    tracing::info!("[push] k8s pod context watcher active");
    loop {
        let wait = match list(api).await {
            Ok(pods) => {
                let _before = shared.write().set_pods(pods);
                LIST_INTERVAL
            }
            Err(error) => {
                let seconds = RETRY_INTERVAL.as_secs();
                tracing::warn!("[k8s] pod watch error: {error} (retrying in {seconds}s)");
                RETRY_INTERVAL
            }
        };
        sleep(wait).await;
    }
}

#[cfg(test)]
mod tests;
