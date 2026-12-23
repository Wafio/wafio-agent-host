use tokio_util::sync::CancellationToken;
use wafio_host_bpf::fake::lsm_maps;

use super::*;

fn plan(attach: bool, state: LsmState) -> LsmPlan {
    LsmPlan {
        attach,
        state,
        note: None,
    }
}

#[test]
fn a_kernel_or_an_object_without_lsm_leaves_the_kill_alone() {
    let dir = tempfile::tempdir().unwrap();
    let beside = dir.path().join("wafio_trace.o");
    let missing = Path::new("/nonexistent/wafio_trace.o");
    fs::write(dir.path().join(LSM_OBJECT), "").unwrap();
    use LsmState::*;
    for (deny, object, plan, loads, expected) in [
        (true, &*beside, plan(true, Active), true, Active),
        (true, &*beside, plan(true, Unverified), true, Unverified),
        (true, &*beside, plan(true, Active), false, Failed),
        (true, missing, plan(true, Active), true, MissingObject),
        (
            true,
            &*beside,
            plan(false, KernelLacksBpf),
            true,
            KernelLacksBpf,
        ),
        (false, &*beside, plan(true, Active), true, Off),
        (false, &*beside, plan(true, Unverified), true, Off),
        (
            false,
            &*beside,
            plan(false, KernelLacksBpf),
            true,
            KernelLacksBpf,
        ),
    ] {
        let (maps, state) = arrange_lsm(deny, object, plan, |path| {
            assert_eq!(path, dir.path().join(LSM_OBJECT));
            loads.then(lsm_maps).ok_or("rejected")
        });
        assert_eq!(state, expected);
        assert_eq!(maps.is_some(), matches!(expected, Active | Unverified));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_object_that_is_not_there_fails_the_start_with_its_path() {
    let following = CancellationToken::new();
    let plan = TracingPlan {
        object: "/nonexistent/wafio_trace.o".into(),
        deny: true,
        protect: ProtectSettings::default(),
        sizes: crate::adapters::fakes::sizes(),
        pin_dir: "/sys/fs/bpf/wafio".into(),
        containers: Containers::start(Default::default()).0,
        following: following.clone().drop_guard(),
    };
    let error = start(plan).err().unwrap();
    assert!(
        error.to_string().contains("/nonexistent/wafio_trace.o"),
        "{error}"
    );
    // Nobody reads the containers of a tracing that did not start.
    assert!(following.is_cancelled());
}

#[test]
fn a_stop_names_every_failure() {
    let failed = |what: &str| Err(anyhow!("{what}"));
    assert!(both(Ok(()), Ok(())).is_ok());
    for (stopped, detached, expected) in [
        (failed("a reader"), Ok(()), "a reader"),
        (Ok(()), failed("a program"), "a program"),
        (
            failed("a reader"),
            failed("a program"),
            "a program; a reader",
        ),
    ] {
        assert_eq!(both(stopped, detached).unwrap_err().to_string(), expected);
    }
}
