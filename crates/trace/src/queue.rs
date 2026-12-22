//! The bounded queue of events to send. It drops noise first, then watched events, then significant ones.

use std::sync::Arc;

use wafio_host_model::trace::{ContainerInfo, QueueClass, TraceEvent};

#[derive(Clone, Debug)]
pub struct QueuedEvent {
    pub event: Arc<TraceEvent>,
    pub class: QueueClass,
    pub container: Option<Arc<ContainerInfo>>,
}
