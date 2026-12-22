use std::{any::Any, fmt};

/// The firewall's own record of its maps, handed back to it for a rollback. Nothing else can read it.
pub struct FirewallSnapshot(Box<dyn Any + Send>);

impl FirewallSnapshot {
    pub fn new(content: impl Any + Send) -> Self {
        Self(Box::new(content))
    }

    /// `None` when another type made the snapshot.
    pub fn into_inner<T: Any>(self) -> Option<T> {
        self.0.downcast().ok().map(|content| *content)
    }
}

impl fmt::Debug for FirewallSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FirewallSnapshot")
    }
}
