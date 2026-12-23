use aya::sys::SyscallError;

use super::{trie::same_prefix, *};
use crate::fake::FakeMap;

fn syscall(errno: Errno) -> maps::MapError {
    maps::MapError::SyscallError(SyscallError {
        call: "bpf_map_update_elem",
        io_error: io::Error::from_raw_os_error(errno.raw_os_error()),
    })
}

#[test]
fn a_full_map_is_told_apart_from_other_failures() {
    for errno in [Errno::TOOBIG, Errno::NOSPC] {
        assert!(matches!(kernel_error(syscall(errno)), MapError::Full));
    }
    for errno in [Errno::PERM, Errno::NOMEM, Errno::INVAL] {
        assert!(matches!(kernel_error(syscall(errno)), MapError::Io(_)));
    }
}

#[test]
fn a_present_and_an_absent_key_are_answers() {
    assert!(!inserted(Err(syscall(Errno::EXIST))).unwrap());
    assert!(inserted(Ok(())).unwrap());
    assert!(!removed(Err(syscall(Errno::NOENT))).unwrap());
    assert!(removed(Err(syscall(Errno::PERM))).is_err());
    let missing: Result<u8, _> = Err(maps::MapError::KeyNotFound);
    assert_eq!(found(missing).unwrap(), None);
}

#[test]
fn a_walk_that_does_not_end_is_cut_off() {
    let mut seen = 0;
    let keys = std::iter::repeat_with(|| Ok(1u32));
    let walk = walk_keys(keys, 8, |_| Ok(Some(())), &mut |_, ()| {
        seen += 1;
        ControlFlow::Continue(())
    });
    assert!(matches!(walk, Err(MapError::Io(_))));
    assert_eq!(seen, 8);
}

#[test]
fn a_walk_skips_a_key_that_left() {
    let mut seen = Vec::new();
    let keys = [1u32, 2].into_iter().map(Ok);
    let get = |key: &u32| Ok((*key == 2).then_some(*key));
    walk_keys(keys, 8, get, &mut |key, _| {
        seen.push(*key);
        ControlFlow::Continue(())
    })
    .unwrap();
    assert_eq!(seen, [2]);
}

#[test]
fn a_walk_over_keys_ends_where_it_is_broken_off() {
    let mut seen = 0;
    let keys = [1u32, 2].into_iter().map(Ok);
    walk_keys(keys, 8, |_| Ok(Some(())), &mut |_, ()| {
        seen += 1;
        ControlFlow::Break(())
    })
    .unwrap();
    assert_eq!(seen, 1);
}

/// A map that only knows `for_each` gets `walk_until` from the trait.
#[test]
fn a_map_without_a_walk_of_its_own_stops_visiting_after_a_break() {
    let fake = FakeMap::new(4);
    for key in 1..4u32 {
        fake.boxed().insert(&key, &9u64).unwrap();
    }
    let keys: BoxMap<u32, ()> = keys_only(fake.boxed());
    let mut seen = Vec::new();
    keys.walk_until(&mut |key, ()| {
        seen.push(*key);
        ControlFlow::Break(())
    })
    .unwrap();
    assert_eq!(seen, [1]);
}

#[test]
fn prefixes_agree_in_their_bits_only() {
    let (a, b) = ([10, 0b1010_0000, 1], [10, 0b1011_0000, 2]);
    assert!(same_prefix(&a, &b, 0));
    assert!(same_prefix(&a, &b, 11));
    assert!(!same_prefix(&a, &b, 12));
    assert!(!same_prefix(&a, &b, 24));
    assert!(same_prefix(&a, &a, 24));
    assert!(!same_prefix(&a, &b, 32));
}

#[test]
fn keys_stay_readable_without_their_values() {
    let fake = FakeMap::new(4);
    fake.boxed().insert(&7u32, &9u64).unwrap();
    let mut keys: BoxMap<u32, ()> = keys_only(fake.boxed());
    assert_eq!(keys.get(&7).unwrap(), Some(()));
    let mut seen = Vec::new();
    keys.for_each(&mut |key, ()| seen.push(*key)).unwrap();
    assert_eq!((seen, keys.capacity()), (vec![7], 4));
    assert!(keys.insert(&8, &()).is_err());
    assert!(keys.remove(&7).unwrap());
    assert!(fake.entries().is_empty());
}

#[test]
fn an_unusable_map_refuses_every_write() {
    let mut map: BoxMap<u32, u32> = refused("trace_enforce_map", "cannot enforce");
    let error = map.insert(&1, &1).unwrap_err();
    assert_eq!(error.to_string(), "map trace_enforce_map: cannot enforce");
    assert!(map.insert_new(&1, &1).is_err());
    assert_eq!(
        (map.get(&1).unwrap(), map.remove(&1).unwrap()),
        (None, false)
    );
}
