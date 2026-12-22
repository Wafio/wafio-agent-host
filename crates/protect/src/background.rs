//! The refresh task and the watch of the trusted files.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use tokio::task::JoinHandle;

pub struct Background {
    refresh: JoinHandle<()>,
}

impl Background {
    pub async fn stop(self) {
        todo!()
    }
}
