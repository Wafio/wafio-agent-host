//! Which kill policies BPF-LSM denies, and on which hooks.

mod support;

use std::collections::BTreeMap;

use support::{Host, Setup, policy};
use wafio_host_bpf::abi::{
    LSM_HOOK_CHMOD, LSM_HOOK_CHOWN, LSM_HOOK_CONNECT, LSM_HOOK_EXEC, LSM_HOOK_MODULE_DATA,
    LSM_HOOK_MODULE_FILE, LSM_HOOK_OPEN, LSM_HOOK_RENAME, LSM_HOOK_SEND, LSM_HOOK_SOCKET,
    LSM_HOOK_UNLINK, LSM_NEED_IP, LSM_NEED_PORT, LSM_NEED_UID, LSM_STAT_ARMED, LSM_STAT_PENDING,
    LSM_STAT_POLICY,
};
use wafio_host_bpf::{Map, PerCpu};
use wafio_host_model::trace::EnforcementPolicy;

async fn denying(policies: Vec<EnforcementPolicy>) -> Host {
    let host = Setup {
        lsm: true,
        ..Setup::default()
    }
    .start()
    .await;
    host.replace(policies);
    host
}

fn hooks(host: &Host, slot: usize) -> Vec<u32> {
    let masks = host.lsm.control().hook_mask;
    (0..)
        .zip(masks)
        .filter(|(_, mask)| mask & 1 << slot != 0)
        .map(|(hook, _)| hook)
        .collect()
}

fn names(host: &Host) -> BTreeMap<String, u64> {
    (host.lsm.names.entries().into_iter())
        .map(|(key, mask)| {
            let text = String::from_utf8_lossy(&key);
            (text.trim_end_matches('\0').to_owned(), mask)
        })
        .collect()
}

fn paths(host: &Host) -> BTreeMap<String, u64> {
    (host.lsm.paths.entries().into_iter())
        .map(|(key, mask)| {
            let len = usize::try_from(key.prefixlen / 8).unwrap();
            (String::from_utf8_lossy(&key.data[..len]).into_owned(), mask)
        })
        .collect()
}

fn kill(id: u32, kinds: &[&str]) -> EnforcementPolicy {
    EnforcementPolicy {
        event_types: kinds.iter().map(|kind| (*kind).to_owned()).collect(),
        ..policy(id, "kill")
    }
}

fn comm(id: u32, kinds: &[&str], terms: &str) -> EnforcementPolicy {
    EnforcementPolicy {
        match_comm: terms.into(),
        ..kill(id, kinds)
    }
}

fn file(id: u32, kinds: &[&str], terms: &str) -> EnforcementPolicy {
    EnforcementPolicy {
        match_filename: terms.into(),
        ..kill(id, kinds)
    }
}

#[tokio::test]
async fn each_policy_gets_the_hooks_where_a_match_is_certain() {
    let host = denying(vec![
        comm(1, &["execve"], "NC, ncat"),
        file(2, &[], "/etc/, shadow"),
        EnforcementPolicy {
            match_uid: Some(1000),
            ..file(3, &["openat"], "/etc/shadow")
        },
        EnforcementPolicy {
            match_dest_ip: "::ffff:10.0.0.9".into(),
            match_dest_port: "4444, 1337".into(),
            ..kill(4, &["connect", "sendto"])
        },
        EnforcementPolicy {
            min_severity: "high".into(),
            ..comm(5, &["openat"], "cat")
        },
        EnforcementPolicy {
            min_severity: "high".into(),
            ..kill(6, &["init_module", "finit_module", "bpf"])
        },
        EnforcementPolicy {
            action: "alert".into(),
            ..comm(7, &[], "nc")
        },
        EnforcementPolicy {
            enabled: false,
            ..comm(8, &[], "nc")
        },
        comm(9, &["execveat"], "nc"),
    ])
    .await;

    assert_eq!(host.enforcer.status().lsm_policies, [1, 2, 3, 4, 6]);
    let file_hooks = [
        LSM_HOOK_EXEC,
        LSM_HOOK_OPEN,
        LSM_HOOK_UNLINK,
        LSM_HOOK_RENAME,
        LSM_HOOK_CHMOD,
        LSM_HOOK_CHOWN,
    ];
    assert_eq!(hooks(&host, 0), [LSM_HOOK_EXEC]);
    assert_eq!(hooks(&host, 1), file_hooks);
    assert_eq!(hooks(&host, 2), [LSM_HOOK_OPEN]);
    assert_eq!(hooks(&host, 3), [LSM_HOOK_CONNECT, LSM_HOOK_SEND]);
    assert_eq!(
        hooks(&host, 4),
        [LSM_HOOK_MODULE_FILE, LSM_HOOK_MODULE_DATA]
    );
    assert_eq!(
        names(&host),
        BTreeMap::from([("nc".into(), 1), ("ncat".into(), 1)])
    );
    // `shadow` is no prefix of a path and stays with the kill; `/etc/shadow` also carries `/etc/`.
    assert_eq!(
        paths(&host),
        BTreeMap::from([("/etc/".into(), 0b010), ("/etc/shadow".into(), 0b110)])
    );
    let control = host.lsm.control();
    assert_eq!(
        (control.need_name, control.need_path, control.need_extra),
        (0b1, 0b110, 0b1100)
    );
    assert_eq!(control.agent_pid, std::process::id());
    let slots = host.lsm.slots.entries();
    assert_eq!(
        (slots[2].1.policy_id, slots[2].1.flags, slots[2].1.uid),
        (3, LSM_NEED_UID, 1000)
    );
    assert_eq!(slots[3].1.flags, LSM_NEED_IP | LSM_NEED_PORT);
    assert_eq!(slots[3].1.ip, [10, 0, 0, 9]);
    assert_eq!(slots[3].1.ports, [4444, 1337, 0, 0, 0, 0, 0, 0]);
}

#[tokio::test]
async fn a_policy_no_hook_can_hold_keeps_the_kill_only() {
    let refused = [
        EnforcementPolicy {
            match_dest_port: "1,2,3,4,5,6,7,8,9".into(),
            ..kill(1, &[])
        },
        file(1, &[], "shadow"),
        EnforcementPolicy {
            match_dest_ip: "10.0.0.1".into(),
            ..file(1, &[], "/tmp/")
        },
        EnforcementPolicy {
            min_severity: "low".into(),
            ..kill(1, &["execve", "openat"])
        },
    ];
    for policy in refused {
        let host = denying(vec![policy.clone()]).await;
        assert!(host.enforcer.status().lsm_policies.is_empty(), "{policy:?}");
        // The object still denies a process with a kill on its way.
        assert_eq!(host.lsm.control().enabled, 1);
    }
}

#[tokio::test]
async fn file_events_start_at_low_and_a_socket_has_no_file_name() {
    let host = denying(vec![
        EnforcementPolicy {
            min_severity: "low".into(),
            ..file(1, &["unlink", "rename"], "/etc/")
        },
        EnforcementPolicy {
            min_severity: "medium".into(),
            ..file(2, &["chmod"], "/etc/")
        },
        comm(3, &["socket"], "nc"),
        file(4, &["socket"], "/etc/"),
    ])
    .await;
    assert_eq!(host.enforcer.status().lsm_policies, [1, 3]);
    assert_eq!(hooks(&host, 0), [LSM_HOOK_UNLINK, LSM_HOOK_RENAME]);
    assert_eq!(hooks(&host, 1), [LSM_HOOK_SOCKET]);
}

#[tokio::test]
async fn an_exact_name_longer_than_the_kernel_keeps_is_listed_as_cut() {
    let long = "systemd-resolved-helper";
    let exact = EnforcementPolicy {
        match_comm_mode: "exact".into(),
        ..comm(1, &[], long)
    };
    let listed: Vec<String> = names(&denying(vec![exact]).await).into_keys().collect();
    assert_eq!(listed, ["systemd-resolve", long]);

    let word = EnforcementPolicy {
        match_comm_mode: "word".into(),
        ..comm(1, &[], long)
    };
    let listed: Vec<String> = names(&denying(vec![word]).await).into_keys().collect();
    assert_eq!(listed, [long]);

    // The cut would fall inside the é, which the matcher never matches.
    let split = "abcdefghijklmnéx";
    let exact = EnforcementPolicy {
        match_comm_mode: "exact".into(),
        ..comm(1, &[], split)
    };
    let listed: Vec<String> = names(&denying(vec![exact]).await).into_keys().collect();
    assert_eq!(listed, [split]);
}

#[tokio::test]
async fn a_policy_without_room_in_the_maps_or_the_slots_keeps_the_kill_only() {
    let many: Vec<String> = (0..1023).map(|n| format!("p{n}")).collect();
    let host = denying(vec![
        comm(1, &["bpf"], &many.join(",")),
        comm(2, &["bpf"], "x1,x2"),
        comm(3, &["bpf"], "p1"),
    ])
    .await;
    assert_eq!(host.enforcer.status().lsm_policies, [1, 3]);
    assert_eq!(names(&host).len(), 1023);

    let many = (1..=69).map(|id| comm(id, &["bpf"], "x")).collect();
    let listed = denying(many).await.enforcer.status().lsm_policies;
    assert_eq!(listed, (1..=64).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_policy_denies_only_where_a_program_runs() {
    let host = Setup {
        lsm: true,
        missing_hooks: &["bpf"],
        ..Setup::default()
    }
    .start()
    .await;
    let report = host.replace(vec![kill(1, &["bpf"]), kill(2, &["socket"])]);
    assert_eq!(report.lsm_policies, 1);
    assert_eq!(host.enforcer.status().lsm_policies, [2]);
}

#[tokio::test]
async fn a_failed_write_leaves_matching_off_until_the_next_change() {
    let host = denying(vec![file(1, &[], "/srv/old")]).await;
    // Matching could not be switched off, so the tables before keep denying.
    host.lsm.ctl.fail_after(0);
    host.replace(vec![file(2, &[], "/srv/data")]);
    assert_eq!(host.enforcer.status().lsm_policies, [1]);
    host.lsm.ctl.heal();

    host.lsm.paths.fail_after(0);
    let report = host.replace(vec![file(1, &[], "/srv/data")]);
    assert_eq!(report.lsm_policies, 0);
    assert!(host.enforcer.status().lsm_policies.is_empty());
    let control = host.lsm.control();
    assert_eq!(control.hook_mask, [0; 12]);
    assert_eq!(control.need_path, u64::MAX);
    assert_eq!(control.enabled, 1, "a kill on its way is still denied");

    host.lsm.paths.heal();
    host.replace(vec![file(1, &[], "/srv/data")]);
    assert_eq!(host.enforcer.status().lsm_policies, [1]);

    // Entries of the old policies are removed.
    host.replace(vec![comm(1, &[], "nc")]);
    assert!(paths(&host).is_empty());
    assert_eq!(names(&host).len(), 1);

    // The tables go through and the control that switches matching on does not.
    host.lsm.ctl.fail_after(1);
    host.replace(vec![comm(1, &[], "ncat")]);
    assert!(host.enforcer.status().lsm_policies.is_empty());
}

#[tokio::test]
async fn the_status_counts_each_kind_of_denial_over_all_cpus() {
    let host = denying(Vec::new()).await;
    let mut stats = host.lsm.stats.clone();
    for (kind, per_cpu) in [
        (LSM_STAT_POLICY, vec![1, 2]),
        (LSM_STAT_PENDING, vec![5]),
        (LSM_STAT_ARMED, vec![7]),
    ] {
        stats.insert(&kind, &PerCpu(per_cpu)).unwrap();
    }
    let status = host.enforcer.status();
    assert_eq!(
        (
            status.lsm_denied,
            status.lsm_denied_killed,
            status.lsm_denied_armed
        ),
        (3, 5, 7)
    );
}
