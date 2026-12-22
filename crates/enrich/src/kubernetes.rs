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
/// A service account that may list the whole cluster gets a few thousand pods into this.
const MAX_LIST: usize = 32 << 20;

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
    items: Vec<Item>,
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

fn parse(body: &[u8]) -> Result<Pods, serde_json::Error> {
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
    Ok(pods)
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
    let request = Request::get("/api/v1/pods")
        .header(HOST, &authority)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Empty::<Bytes>::new())?;
    let answer = async {
        let stream = http::tls(&authority, host, roots).await?;
        let response = http::send(stream, request).await?;
        response.body("k8s api", MAX_LIST).await
    };
    Ok(parse(&timeout(LIST_TIMEOUT, answer).await??)?)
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
                shared.write().set_pods(pods);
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
