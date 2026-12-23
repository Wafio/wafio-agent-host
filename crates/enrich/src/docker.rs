//! The part of the Docker Engine API that says which containers run. Podman serves the same.

use std::{path::Path, time::Duration};

use bytes::Bytes;
use http_body_util::Empty;
use hyper::{Request, header::HOST};
use serde::Deserialize;
use tokio::time::{Instant, timeout};

use crate::{
    error::Error,
    http::{self, Response},
    json::null_as_default,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// After this a list takes its containers without their details, so that a runtime which stopped answering inspects
/// does not hold up the events behind it for one timeout per container.
const INSPECT_BUDGET: Duration = Duration::from_secs(30);
const MAX_LIST: usize = 2 << 20;
/// An inspect carries the whole environment of the container.
const MAX_INSPECT: usize = 2 << 20;
const MAX_EVENT: usize = 256 << 10;

/// `filters={"type":["container"]}`
const EVENTS: &str = "/events?filters=%7B%22type%22%3A%5B%22container%22%5D%7D";

/// What the runtime says about one container.
#[derive(Clone, Debug, Default)]
pub(crate) struct Description {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) image: String,
    pub(crate) pod: String,
    pub(crate) namespace: String,
    pub(crate) privileged: bool,
    /// Of the init process; 0 when it is not running or not known.
    pub(crate) pid: u32,
    /// The inspect answered, so `privileged` and `pid` say something.
    pub(crate) inspected: bool,
}

#[derive(Default, Deserialize)]
struct PodLabels {
    #[serde(rename = "io.kubernetes.pod.name", default)]
    pod: String,
    #[serde(rename = "io.kubernetes.pod.namespace", default)]
    namespace: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Listed {
    #[serde(deserialize_with = "null_as_default")]
    id: String,
    #[serde(deserialize_with = "null_as_default")]
    names: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    image: String,
    #[serde(deserialize_with = "null_as_default")]
    labels: PodLabels,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Inspected {
    #[serde(deserialize_with = "null_as_default")]
    name: String,
    #[serde(deserialize_with = "null_as_default")]
    config: Config,
    #[serde(deserialize_with = "null_as_default")]
    host_config: HostConfig,
    #[serde(deserialize_with = "null_as_default")]
    state: State,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Config {
    #[serde(deserialize_with = "null_as_default")]
    image: String,
    #[serde(deserialize_with = "null_as_default")]
    labels: PodLabels,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct HostConfig {
    privileged: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct State {
    pid: u32,
}

fn without_slash(mut name: String) -> String {
    if name.starts_with('/') {
        name.remove(0);
    }
    name
}

async fn request(socket: &Path, path: &str) -> Result<Response, Error> {
    let request = Request::get(path)
        .header(HOST, "docker")
        .body(Empty::<Bytes>::new())?;
    http::send(http::unix(socket).await?, request).await
}

async fn get(socket: &Path, path: &str, cap: usize) -> Result<Vec<u8>, Error> {
    let answer = async { request(socket, path).await?.body("docker API", cap).await };
    timeout(REQUEST_TIMEOUT, answer).await?
}

/// The running containers. One whose inspect fails is listed without privilege and cgroup.
pub(crate) async fn list(socket: &Path) -> Result<Vec<Description>, Error> {
    let body = get(socket, "/containers/json?all=false", MAX_LIST).await?;
    let listed: Option<Vec<Listed>> = serde_json::from_slice(&body)?;
    let deadline = Instant::now() + INSPECT_BUDGET;
    let mut containers = Vec::new();
    for container in listed.unwrap_or_default() {
        let details = if Instant::now() < deadline {
            inspect(socket, &container.id).await.unwrap_or_default()
        } else {
            Description::default()
        };
        containers.push(Description {
            name: without_slash(container.names.into_iter().next().unwrap_or_default()),
            image: container.image,
            pod: container.labels.pod,
            namespace: container.labels.namespace,
            id: container.id,
            ..details
        });
    }
    Ok(containers)
}

/// The id goes into a request path.
fn is_id(id: &str) -> bool {
    (12..=128).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) async fn inspect(socket: &Path, id: &str) -> Result<Description, Error> {
    if !is_id(id) {
        return Err(Error::Id);
    }
    let body = get(socket, &format!("/containers/{id}/json"), MAX_INSPECT).await?;
    let inspected: Inspected = serde_json::from_slice(&body)?;
    Ok(Description {
        id: id.to_owned(),
        name: without_slash(inspected.name),
        image: inspected.config.image,
        pod: inspected.config.labels.pod,
        namespace: inspected.config.labels.namespace,
        privileged: inspected.host_config.privileged,
        pid: inspected.state.pid,
        inspected: true,
    })
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct Event {
    #[serde(rename = "Action", default)]
    pub(crate) action: String,
    #[serde(rename = "Actor", default, deserialize_with = "null_as_default")]
    pub(crate) actor: Actor,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct Actor {
    #[serde(rename = "ID", default)]
    pub(crate) id: String,
}

/// The container events of a runtime, one JSON object after another.
pub(crate) struct Events {
    response: Response,
    buffer: Vec<u8>,
}

/// Subscribes. Only the head of the answer has a time limit: the events come when they come.
pub(crate) async fn subscribe(socket: &Path) -> Result<Events, Error> {
    let response = timeout(REQUEST_TIMEOUT, request(socket, EVENTS)).await??;
    response.check("docker events API")?;
    Ok(Events {
        response,
        buffer: Vec::new(),
    })
}

impl Events {
    /// `None` when the runtime ends the stream. Safe to cancel.
    pub(crate) async fn next(&mut self) -> Result<Option<Event>, Error> {
        loop {
            let mut values = serde_json::Deserializer::from_slice(&self.buffer).into_iter();
            match values.next() {
                Some(Ok(event)) => {
                    let used = values.byte_offset();
                    self.buffer.drain(..used);
                    return Ok(Some(event));
                }
                Some(Err(error)) if !error.is_eof() => return Err(error.into()),
                _ => {}
            }
            if self.buffer.len() > MAX_EVENT {
                return Err(Error::TooLarge(MAX_EVENT));
            }
            let Some(chunk) = self.response.chunk().await? else {
                return Ok(None);
            };
            self.buffer.extend_from_slice(&chunk);
        }
    }
}

#[cfg(test)]
mod tests;
