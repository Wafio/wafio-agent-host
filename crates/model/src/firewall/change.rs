use super::{CountryEntry, FullConfig, IpEntry, PortPolicy, PortPolicyConfig, PortPolicyKey};

/// A change to one part of the firewall that an operator makes on the host.
#[derive(Clone, Debug, PartialEq)]
pub enum ListChange {
    SetConfig(FullConfig),
    AddBlocked(Vec<IpEntry>),
    RemoveBlocked(Vec<IpEntry>),
    /// Addresses the WAF agent bans for a time. A push from the control plane keeps them.
    Jail(Vec<IpEntry>),
    AddAllowed(Vec<IpEntry>),
    RemoveAllowed(Vec<IpEntry>),
    AddEgressBlocked(Vec<IpEntry>),
    RemoveEgressBlocked(Vec<IpEntry>),
    SetCountries(Vec<CountryEntry>),
    UpsertPortPolicies(Vec<PortPolicy>),
    RemovePortPolicy(PortPolicyKey),
    SetPortPolicyConfig(PortPolicyConfig),
}

/// How a change went, entry by entry: one bad entry does not stop the others.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListOutcome {
    /// Entries added or removed.
    pub done: usize,
    /// One text for each entry that failed, starting with the entry.
    pub errors: Vec<String>,
    /// A map refused an entry because it is full.
    pub full: bool,
}
