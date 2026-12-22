//! The known containers by cgroup id and by container id.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{collections::HashMap, sync::Arc};

use wafio_host_model::trace::ContainerInfo;

#[derive(Debug, Default)]
pub(crate) struct Index {
    by_cgroup: HashMap<u64, Arc<ContainerInfo>>,
}
