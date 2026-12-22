//! Adds, lists and removes clsact filters and the clsact qdisc of one interface.
//!
//! Never remove a filter with rtnetlink's `TrafficFilterDelRequest`: it names no priority, and the kernel then removes
//! every filter of the hook, those of other software too. List the filters, pick ours by the handle and the `wafio_`
//! prefix of the name, and send a raw `DelTrafficFilter` with the ifindex, parent, handle and `tcm_info` of the listed
//! filter. Refuse one whose priority is 0. An add request holds the protocol in network byte order.
