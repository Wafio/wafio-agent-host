//! Decodes the perf records and holds them for the send queue and for readers.
//!
//! A packet the parser refused has no address: the event says `::`, `IpAddr::V6(Ipv6Addr::UNSPECIFIED)`.
