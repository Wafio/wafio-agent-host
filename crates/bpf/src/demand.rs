//! The probes that run only while a policy or Kill blocking needs their events.

/// What the policies in force need besides the probes that always run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeNeeds {
    /// `accept` events.
    pub accepts: bool,
    /// The files that opens reach.
    pub open_files: bool,
    /// Unlinks through io_uring.
    pub unlinks: bool,
    /// Renames and links through io_uring.
    pub renames: bool,
    /// Sends that BPF-LSM refuses.
    pub refused_sends: bool,
}

/// Its own trait so that the policies can be tested without a kernel.
pub trait DemandProbes: Send + Sync {
    /// Attaches what `needs` asks for and takes the others off. A wait for the kernel ends after a second; the probe
    /// follows then. Hold no lock that a reader of the rings takes.
    fn follow(&self, needs: ProbeNeeds);
}
