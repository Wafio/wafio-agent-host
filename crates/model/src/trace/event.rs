//! One runtime event and its JSON form.

use std::{borrow::Cow, net::IpAddr};

use serde::{Serialize, Serializer, ser::SerializeStruct};

use super::{Action, Category, ContainerInfo, Severity};
use crate::Timestamp;

/// Whether the traced operation worked. Most probes run before the kernel knows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ActivityOutcome {
    #[default]
    Attempt,
    Success,
    Failure,
}

/// What became of a kill.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SignalOutcome {
    /// The object does not say.
    Unknown,
    /// Left to the kernel; an update of the event follows.
    Requested,
    /// The kernel took the signal, which does not prove that the process ended.
    Accepted,
    Failed,
    /// The process did not enter the kernel again in time.
    Expired,
    /// The process was gone, and BPF-LSM had denied its last step.
    Blocked,
}

/// Never changes once it is stored: the stores and the send queue share it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TraceEvent {
    pub id: Box<str>,
    /// Completes the event with the same id that was sent before.
    pub outcome_update: bool,
    /// Since boot; not sent.
    pub monotonic_ns: u64,
    /// Since boot; 0 when unknown.
    pub process_start_ns: u64,
    pub signal_outcome: Option<SignalOutcome>,
    pub signal_error: i32,
    pub activity_outcome: ActivityOutcome,
    pub timestamp: Timestamp,
    pub cgroup_id: u64,
    pub pid: u32,
    pub tid: u32,
    pub parent_pid: u32,
    pub uid: u32,
    pub gid: u32,
    /// Id of the [`EventKind`](super::EventKind), 0 for a report of the agent itself.
    pub kind: u32,
    pub name: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub comm: Box<str>,
    pub filename: Box<str>,
    pub args: Box<str>,
    /// The directory a relative `filename` was resolved with.
    pub cwd: Box<str>,
    /// `filename` is relative and stays so: the directory could not be read.
    pub path_unresolved: bool,
    /// The flags of an `openat2` could not be read and are taken as read-write.
    pub args_unreadable: bool,
    /// The kernel saw a protected process, or a child it forked that ran no other program since.
    pub exe_verified: bool,
    pub flags: u32,
    pub return_value: i64,
    pub detail: u32,
    pub port: u16,
    pub address_family: u16,
    pub address: Option<IpAddr>,
    pub description: Cow<'static, str>,
    pub action: Action,
    pub policy_id: u32,
    pub parent_comm: Box<str>,
    pub grandparent_comm: Box<str>,
}

/// An event with its container, as the control plane and the local API read it.
#[derive(Clone, Copy, Debug)]
pub struct EventRecord<'a> {
    pub event: &'a TraceEvent,
    pub container: Option<&'a ContainerInfo>,
}

impl Serialize for TraceEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let record = EventRecord {
            event: self,
            container: None,
        };
        record.serialize(serializer)
    }
}

impl Serialize for EventRecord<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // The count is a hint that JSON ignores.
        let mut fields = Fields(serializer.serialize_struct("TraceEvent", 48)?);
        let event = self.event;
        fields.origin(event)?;
        fields.operation(event)?;
        if let Some(container) = self.container {
            fields.container(container)?;
        }
        fields.0.end()
    }
}

/// Writes the fields in wire order; `some` leaves out an empty value.
struct Fields<S>(S);

impl<S: SerializeStruct> Fields<S> {
    fn always<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), S::Error> {
        self.0.serialize_field(key, value)
    }

    fn some<T: Serialize + Default + PartialEq>(
        &mut self,
        key: &'static str,
        value: T,
    ) -> Result<(), S::Error> {
        if value == T::default() {
            return self.0.skip_field(key);
        }
        self.0.serialize_field(key, &value)
    }

    fn origin(&mut self, event: &TraceEvent) -> Result<(), S::Error> {
        self.some("event_id", &*event.id)?;
        self.some("outcome_update", event.outcome_update)?;
        if event.process_start_ns != 0 {
            // A string: JavaScript cannot hold every u64.
            self.always("process_start_ns", &event.process_start_ns.to_string())?;
        }
        self.some("signal_outcome", event.signal_outcome)?;
        self.some("signal_error", event.signal_error)?;
        // A report of the agent itself is no operation: it has no outcome, kernel time or action.
        match event.kind {
            0 => self.always("activity_outcome", "")?,
            _ => self.always("activity_outcome", &event.activity_outcome)?,
        }
        self.always("timestamp", &event.timestamp)?;
        let nanos = match event.kind {
            0 => 0,
            _ => event.timestamp.unix_nanos(),
        };
        self.always("timestamp_ns", &nanos)?;
        self.always("cgroup_id", &event.cgroup_id)?;
        self.always("pid", &event.pid)?;
        self.always("tid", &event.tid)?;
        self.always("ppid", &event.parent_pid)?;
        self.always("uid", &event.uid)?;
        self.always("gid", &event.gid)?;
        self.always("event_type", &event.kind)?;
        self.always("event_name", event.name)?;
        self.always("category", &event.category)?;
        self.always("severity", &event.severity.number())?;
        self.always("severity_name", event.severity.name())
    }

    fn operation(&mut self, event: &TraceEvent) -> Result<(), S::Error> {
        self.always("comm", &event.comm)?;
        self.some("filename", &*event.filename)?;
        self.some("args", &*event.args)?;
        self.some("cwd", &*event.cwd)?;
        self.some("path_unresolved", event.path_unresolved)?;
        self.some("args_unreadable", event.args_unreadable)?;
        self.some("exe_verified", event.exe_verified)?;
        self.some("flags", event.flags)?;
        self.some("ret_val", event.return_value)?;
        self.some("detail", event.detail)?;
        self.some("port", event.port)?;
        self.some("addr_family", event.address_family)?;
        self.some("addr", event.address)?;
        self.some("description", &*event.description)?;
        self.always("action", &event.action.number())?;
        match event.kind {
            0 => self.always("action_name", "")?,
            _ => self.always("action_name", event.action.name())?,
        }
        self.some("policy_id", event.policy_id)?;
        self.some("parent_comm", &*event.parent_comm)?;
        self.some("grandparent_comm", &*event.grandparent_comm)
    }

    fn container(&mut self, container: &ContainerInfo) -> Result<(), S::Error> {
        self.some("container_id", &*container.id)?;
        self.some("container_image", &*container.image)?;
        self.some("container_name", &*container.name)?;
        self.always("is_container", &true)?;
        self.some("is_privileged", container.privileged)?;
        self.some("k8s_pod", &*container.pod)?;
        self.some("k8s_namespace", &*container.namespace)?;
        self.some("k8s_service_account", &*container.service_account)
    }
}

#[cfg(test)]
mod tests;
