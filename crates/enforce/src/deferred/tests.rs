use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use wafio_host_bpf::abi::{
    DEFERRED_CLAIMED, DEFERRED_DONE, DEFERRED_NEW, DEFERRED_PENDING, DeferredSignal,
};
use wafio_host_bpf::fake::FakeMap;
use wafio_host_bpf::{Map, MapError};
use wafio_host_model::trace::TraceEvent;

use super::{CLAIM_GRACE_NS, Deferred, done};

/// A map whose reads fail while the flag is set.
struct Unreadable(FakeMap<u32, DeferredSignal>, Arc<AtomicBool>);

impl Map<u32, DeferredSignal> for Unreadable {
    fn get(&self, key: &u32) -> Result<Option<DeferredSignal>, MapError> {
        if self.1.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("read failed by the test").into());
        }
        self.0.get(key)
    }

    fn insert(&mut self, key: &u32, value: &DeferredSignal) -> Result<(), MapError> {
        self.0.insert(key, value)
    }

    fn insert_new(&mut self, key: &u32, value: &DeferredSignal) -> Result<bool, MapError> {
        self.0.insert_new(key, value)
    }

    fn remove(&mut self, key: &u32) -> Result<bool, MapError> {
        self.0.remove(key)
    }

    fn for_each(&self, visit: &mut dyn FnMut(&u32, &DeferredSignal)) -> Result<(), MapError> {
        self.0.for_each(visit)
    }

    fn capacity(&self) -> u32 {
        self.0.capacity()
    }
}

#[test]
fn a_request_whose_entry_cannot_be_read_is_kept() {
    let broken = Arc::new(AtomicBool::new(false));
    let map = Unreadable(FakeMap::new(4), broken.clone());
    let mut deferred = Deferred::new(Some(Box::new(map)));
    let event = TraceEvent {
        pid: 41,
        process_start_ns: 7,
        monotonic_ns: 100,
        ..TraceEvent::default()
    };
    deferred.request(&event, 1, 100).unwrap();
    broken.store(true, Ordering::Relaxed);
    assert!(deferred.collect(u64::MAX).is_empty());
    broken.store(false, Ordering::Relaxed);
    assert_eq!(deferred.collect(u64::MAX).len(), 1);
}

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
