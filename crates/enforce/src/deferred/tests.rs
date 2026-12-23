use wafio_host_bpf::abi::{
    DEFERRED_CLAIMED, DEFERRED_DONE, DEFERRED_NEW, DEFERRED_PENDING, DeferredSignal,
};

use super::{CLAIM_GRACE_NS, done};

#[test]
fn a_request_is_read_only_once_it_cannot_change() {
    let pending = DEFERRED_PENDING;
    let cases = [
        ("completed", DEFERRED_DONE, 0, 50, true),
        ("completed with an error", DEFERRED_DONE, -3, 50, true),
        (
            "the state shows before the result",
            DEFERRED_DONE,
            pending,
            500,
            false,
        ),
        ("claimed and running", DEFERRED_CLAIMED, pending, 500, false),
        (
            "claim given up",
            DEFERRED_CLAIMED,
            pending,
            100 + CLAIM_GRACE_NS,
            true,
        ),
        ("waiting", DEFERRED_NEW, pending, 50, false),
        ("never claimed", DEFERRED_NEW, pending, 100, true),
        ("a state the kernel does not write", 7, 0, 500, false),
    ];
    for (what, state, result, now, expected) in cases {
        let record = DeferredSignal {
            state,
            result,
            expires_ns: 100,
            ..DeferredSignal::default()
        };
        assert_eq!(done(&record, now), expected, "{what}");
    }
}
