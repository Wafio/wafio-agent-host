//! Compares the constants with the `#define`s of the C sources.

use std::fs;

use super::*;

const SOURCES: [&str; 6] = [
    "wafio_common.h",
    "wafio_xdp.c",
    "wafio_tc.c",
    "wafio_trace.h",
    "wafio_trace.c",
    "wafio_lsm.c",
];

macro_rules! constants {
    ($($constant:ident = $define:literal,)*) => {
        [$(($define, $constant as u64),)*]
    };
}

/// Decimal, hexadecimal or `(1U << n)`.
fn number(text: &str) -> Option<u64> {
    let text = text.trim_matches(['(', ')', ' ']);
    if let Some((base, shift)) = text.split_once("<<") {
        return Some(number(base)? << number(shift)?);
    }
    let digits = text.trim_end_matches(['U', 'L', 'u', 'l']);
    match digits.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => digits.parse().ok(),
    }
}

fn define(sources: &str, name: &str) -> Option<u64> {
    sources.lines().find_map(|line| {
        let (found, value) = line
            .strip_prefix("#define ")?
            .split_once(char::is_whitespace)?;
        let value = value.split("/*").next()?;
        (found == name).then(|| number(value)).flatten()
    })
}

#[test]
fn constants_equal_the_defines() {
    let sources: String = SOURCES
        .map(|file| fs::read_to_string(format!("../../internal/ebpf/bpf/{file}")).unwrap())
        .concat();
    let constants = constants! {
        ACTION_ALLOW = "ACTION_ALLOW",
        ACTION_DROP = "ACTION_DROP",
        ACTION_LOG = "ACTION_LOG",
        ACTION_RATELIMIT = "ACTION_RATELIMIT",
        ACTION_WOULD_DROP = "ACTION_WOULD_DROP",
        RULE_BLOCKLIST = "RULE_BLOCKLIST",
        RULE_ALLOWLIST = "RULE_ALLOWLIST",
        MAX_SCAN_PORTS = "MAX_SCAN_PORTS",
        MAX_CP_ENDPOINTS = "MAX_CP_ENDPOINTS",
        PORT_DIR_INGRESS = "PORT_DIR_INGRESS",
        PORT_DIR_EGRESS = "PORT_DIR_EGRESS",
        PORT_DIR_BOTH = "PORT_DIR_BOTH",
        CONN_HOST_ACKED = "CONN_HOST_ACKED",
        CONN_VERIFIED = "CONN_VERIFIED",
        CONN_REPLY = "CONN_REPLY",
        CONN_OUTBOUND = "CONN_OUTBOUND",
        CONN_TCP_TTL_NS = "CONN_TCP_TTL_NS",
        CONN_UDP_TTL_NS = "CONN_UDP_TTL_NS",
        GEO_CIDR_BLOCKED = "GEO_CIDR_BLOCKED",
        GEO_CIDR_ALLOWED = "GEO_CIDR_ALLOWED",
        GEO_MODE_BLOCK = "GEO_MODE_BLOCK",
        GEO_MODE_ALLOW = "GEO_MODE_ALLOW",
        GEO_EVENT_BLOCK_MODE = "GEO_EVENT_BLOCK_MODE",
        GEO_EVENT_ALLOW_MODE = "GEO_EVENT_ALLOW_MODE",
        STATE_FULL_RATE = "STATE_FULL_RATE",
        STATE_FULL_SYN = "STATE_FULL_SYN",
        TRACE_ACTION_MONITOR = "TRACE_ACTION_MONITOR",
        TRACE_ACTION_ALERT = "TRACE_ACTION_ALERT",
        TRACE_ACTION_KILL = "TRACE_ACTION_KILL",
        TRACE_ACTION_SIMULATE = "TRACE_ACTION_SIMULATE",
        LSM_HOOKS = "LSM_HOOKS",
        LSM_SLOTS = "LSM_SLOTS",
        LSM_HOOK_EXEC = "LSM_HOOK_EXEC",
        LSM_HOOK_OPEN = "LSM_HOOK_OPEN",
        LSM_HOOK_CONNECT = "LSM_HOOK_CONNECT",
        LSM_HOOK_SEND = "LSM_HOOK_SEND",
        LSM_HOOK_MODULE_FILE = "LSM_HOOK_MODULE_FILE",
        LSM_HOOK_MODULE_DATA = "LSM_HOOK_MODULE_DATA",
        LSM_HOOK_BPF = "LSM_HOOK_BPF",
        LSM_HOOK_UNLINK = "LSM_HOOK_UNLINK",
        LSM_HOOK_RENAME = "LSM_HOOK_RENAME",
        LSM_HOOK_CHMOD = "LSM_HOOK_CHMOD",
        LSM_HOOK_CHOWN = "LSM_HOOK_CHOWN",
        LSM_HOOK_SOCKET = "LSM_HOOK_SOCKET",
        LSM_NEED_UID = "LSM_NEED_UID",
        LSM_NEED_IP = "LSM_NEED_IP",
        LSM_NEED_PORT = "LSM_NEED_PORT",
        LSM_STAT_POLICY = "LSM_STAT_POLICY",
        LSM_STAT_PENDING = "LSM_STAT_PENDING",
        LSM_STAT_ARMED = "LSM_STAT_ARMED",
        LSM_ARM_ON = "LSM_ARM_ON",
        LSM_ARM_PUBLIC = "LSM_ARM_PUBLIC",
        MAX_ALLOW_SCOPES = "ALLOW_MAX_SCOPES",
        ALLOW_FLAG_ALL = "ALLOW_F_ALL",
        CONN_TCP_ESTABLISHED_TTL_NS = "CONN_TCP_EST_TTL_NS",
        STATE_FULL_PORT_SCAN = "STATE_FULL_PORTSCAN",
        REASON_BLOCKLIST = "EVENT_REASON_BLOCKLIST",
        REASON_RATELIMIT_PPS = "EVENT_REASON_RATELIMIT_PPS",
        REASON_RATELIMIT_BPS = "EVENT_REASON_RATELIMIT_BPS",
        REASON_SYNFLOOD = "EVENT_REASON_SYNFLOOD",
        REASON_CONNTRACK = "EVENT_REASON_CONNTRACK",
        REASON_GEOBLOCK = "EVENT_REASON_GEOBLOCK",
        REASON_PORT_SCAN = "EVENT_REASON_PORT_SCAN",
        REASON_ALLOWLIST = "EVENT_REASON_ALLOWLIST",
        REASON_HTTP_PATTERN = "EVENT_REASON_HTTP_PATTERN",
        REASON_PAYLOAD_SIZE = "EVENT_REASON_PAYLOAD_SIZE",
        REASON_PORT_POLICY = "EVENT_REASON_PORT_POLICY",
        REASON_EGRESS_IP = "EVENT_REASON_EGRESS_IP",
        REASON_PACKET_PARSE = "EVENT_REASON_PACKET_PARSE",
        PROC_PROTECTED = "TRACE_PROC_PROTECTED",
        EVENT_ARGS_UNREADABLE = "TRACE_EVT_ARGS_UNREADABLE",
        EVENT_DIRFDS = "TRACE_EVT_DIRFDS",
        EVENT_OPEN_RESULT = "TRACE_EVT_OPEN_RESULT",
        EVENT_PATH_LATE = "TRACE_EVT_PATH_LATE",
        OPEN_RESULT = "TRACE_OPEN_RESULT",
        OPEN_NO_FULL = "TRACE_OPEN_NO_FULL",
        OPEN_NO_NEXT = "TRACE_OPEN_NO_NEXT",
        OPEN_NO_EXIT = "TRACE_OPEN_NO_EXIT",
        OPEN_NO_RESTART = "TRACE_OPEN_NO_RESTART",
        PRIORITY_ROUTED = "TRACE_PRIO_ROUTED",
        PRIORITY_FULL = "TRACE_PRIO_FULL",
        PRIORITY_LOST = "TRACE_PRIO_LOST",
        FNV64_OFFSET = "TRACE_FNV64_OFFSET",
        FNV64_PRIME = "TRACE_FNV64_PRIME",
        FORK_BUDGET_LEFT = "TRACE_PROTECTED_BUDGET_SLOT",
        FORK_BUDGET_REFUSED = "TRACE_PROTECTED_REFUSED_SLOT",
        FORK_BUDGET_LIMIT = "TRACE_PROTECTED_LIMIT_SLOT",
        DEFERRED_PENDING = "TRACE_DEFERRED_PENDING",
        PROTECT_ANY = "TRACE_PROTECTED_IMAGE_ANY",
        PROTECT_ROOT = "TRACE_PROTECTED_IMAGE_ROOT",
        PROTECT_UNIT = "TRACE_PROTECTED_IMAGE_UNIT",
        PROTECT_KEEP_ON_SETUID = "TRACE_PROTECTED_IMAGE_KEEP_ON_SETUID",
        KEEP_NAME = "TRACE_KEEP_NAME",
        KEEP_DIRECTORY = "TRACE_KEEP_DIR",
        KEEP_WRITE = "TRACE_KEEP_WRITE",
    };
    for (name, value) in constants {
        assert_eq!(define(&sources, name), Some(value), "{name}");
    }
}
