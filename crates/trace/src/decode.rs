//! Turns a ring record into an event, in place.
//!
//! An IPv4 address is always reported, `0.0.0.0` too; an all-zero IPv6 address is left out, and a mapped one becomes
//! IPv4. An unknown severity counts as info and an unknown action as monitor. The Go agent passes those two numbers on;
//! the golden case holds both results.
