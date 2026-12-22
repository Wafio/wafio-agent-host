use serde::Serialize;

use crate::wire;

/// The container a process runs in, with the pod when Kubernetes runs it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ContainerInfo {
    /// The first 12 characters.
    #[serde(rename = "container_id", skip_serializing_if = "str::is_empty")]
    pub id: Box<str>,
    #[serde(rename = "container_image", skip_serializing_if = "str::is_empty")]
    pub image: Box<str>,
    #[serde(rename = "container_name", skip_serializing_if = "str::is_empty")]
    pub name: Box<str>,
    #[serde(rename = "is_privileged", skip_serializing_if = "wire::is_empty")]
    pub privileged: bool,
    #[serde(rename = "k8s_pod", skip_serializing_if = "str::is_empty")]
    pub pod: Box<str>,
    #[serde(rename = "k8s_namespace", skip_serializing_if = "str::is_empty")]
    pub namespace: Box<str>,
    #[serde(rename = "k8s_service_account", skip_serializing_if = "str::is_empty")]
    pub service_account: Box<str>,
}
