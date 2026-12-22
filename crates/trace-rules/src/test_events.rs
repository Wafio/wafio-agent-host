//! Events built from the JSON form that the golden files hold.

use std::borrow::Cow;

use serde_json::Value;
use wafio_host_model::{
    Timestamp,
    trace::{Action, Category, ContainerInfo, EVENT_KINDS, Severity, TraceEvent},
};

/// A field the Rust types cannot hold is read as the decoder reads it: an unknown severity as info, an address that is
/// none as absent, and an address without its zone.
pub(crate) fn event(json: &Value) -> TraceEvent {
    let text = |key: &str| Box::<str>::from(json[key].as_str().unwrap_or_default());
    let number = |key: &str| json[key].as_u64().unwrap_or_default();
    let flag = |key: &str| json[key].as_bool().unwrap_or_default();
    let name = json["event_name"].as_str().unwrap_or_default();
    let name = EVENT_KINDS
        .iter()
        .find(|kind| kind.name == name)
        .map_or_else(|| &*String::from(name).leak(), |kind| kind.name);
    let category = json["category"]
        .as_str()
        .unwrap_or_default()
        .split(',')
        .filter_map(Category::from_name)
        .fold(Category::default(), Category::union);
    let address = json["addr"]
        .as_str()
        .and_then(|address| address.split('%').next()?.parse().ok());
    TraceEvent {
        outcome_update: flag("outcome_update"),
        process_start_ns: json["process_start_ns"]
            .as_str()
            .and_then(|start| start.parse().ok())
            .unwrap_or_default(),
        timestamp: Timestamp::from_unix_nanos(json["timestamp_ns"].as_i64().unwrap_or_default()),
        cgroup_id: number("cgroup_id"),
        pid: number("pid") as u32,
        tid: number("tid") as u32,
        parent_pid: number("ppid") as u32,
        uid: number("uid") as u32,
        gid: number("gid") as u32,
        kind: number("event_type") as u32,
        name,
        category,
        severity: Severity::from_number(number("severity") as u32).unwrap_or_default(),
        comm: text("comm"),
        filename: text("filename"),
        args: text("args"),
        path_unresolved: flag("path_unresolved"),
        exe_verified: flag("exe_verified"),
        flags: number("flags") as u32,
        return_value: json["ret_val"].as_i64().unwrap_or_default(),
        detail: number("detail") as u32,
        port: number("port") as u16,
        address_family: number("addr_family") as u16,
        address,
        description: Cow::Owned(json["description"].as_str().unwrap_or_default().to_owned()),
        action: Action::from_number(number("action") as u32).unwrap_or_default(),
        parent_comm: text("parent_comm"),
        grandparent_comm: text("grandparent_comm"),
        ..TraceEvent::default()
    }
}

pub(crate) fn container(json: &Value) -> Option<ContainerInfo> {
    let image = json["container_image"].as_str().unwrap_or_default();
    let name = json["container_name"].as_str().unwrap_or_default();
    let present = json["is_container"].as_bool().unwrap_or_default();
    (present || !image.is_empty() || !name.is_empty()).then(|| ContainerInfo {
        image: image.into(),
        name: name.into(),
        ..ContainerInfo::default()
    })
}

/// An `openat` of `filename` by root, for reading.
pub(crate) fn open(comm: &str, filename: &str) -> TraceEvent {
    TraceEvent {
        name: "openat",
        category: Category::FILE,
        comm: comm.into(),
        filename: filename.into(),
        ..TraceEvent::default()
    }
}
