//! A part of the agent in the kernel, as the order of a run sees it.

/// The threads and programs behind a running part. The calls block: make them off the async tasks.
pub(super) trait Work: Send {
    /// A thread ended by itself, so the part no longer does its work.
    fn failed(&self) -> bool {
        false
    }

    /// Ends the threads, then detaches the programs.
    fn stop(self: Box<Self>) -> anyhow::Result<()>;
}

pub(super) struct Started<T> {
    pub part: T,
    pub work: Box<dyn Work>,
}

/// Loads, attaches and starts a part. It blocks, and needs the runtime of its caller.
pub(super) type Starter<T> = Box<dyn FnOnce() -> anyhow::Result<Started<T>> + Send>;
