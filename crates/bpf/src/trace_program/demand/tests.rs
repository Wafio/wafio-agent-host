use std::sync::mpsc::{self, Receiver, Sender};

use super::*;

/// What the fake kernel was asked, in order.
#[derive(Debug, PartialEq, Eq)]
enum Call {
    Attach(&'static str),
    Release(&'static str),
}

#[derive(Default)]
struct Fake {
    calls: Arc<Mutex<Vec<Call>>>,
    /// An attach of `inet_csk_accept` waits for a message here.
    gate: Option<Receiver<()>>,
    /// And its release here.
    release_gate: Option<Receiver<()>>,
    refuse: Option<(&'static str, bool)>,
    stays: Option<&'static str>,
}

impl Kernel for Fake {
    fn attach(&mut self, probe: &TraceProbe) -> Result<Link, Failure> {
        self.calls.lock().unwrap().push(Call::Attach(probe.name));
        if probe.name == "inet_csk_accept"
            && let Some(gate) = &self.gate
        {
            gate.recv().unwrap();
        }
        match self.refuse {
            Some((name, absent)) if name == probe.name => Err(Failure {
                reason: "refused".to_owned(),
                absent,
            }),
            _ => Ok(Box::new(())),
        }
    }

    fn release(&mut self, probe: &TraceProbe) {
        self.calls.lock().unwrap().push(Call::Release(probe.name));
        if let Some(gate) = &self.release_gate {
            gate.recv().unwrap();
        }
    }

    fn stays(&self, probe: &TraceProbe) -> bool {
        self.stays == Some(probe.name)
    }
}

fn start(fake: Fake) -> (TraceDemand, Arc<Mutex<Vec<Call>>>) {
    let calls = Arc::clone(&fake.calls);
    (TraceDemand::with_kernel(fake), calls)
}

fn gated() -> (Fake, Sender<()>) {
    let (open, gate) = mpsc::channel();
    let fake = Fake {
        gate: Some(gate),
        ..Fake::default()
    };
    (fake, open)
}

const ACCEPTS: ProbeNeeds = ProbeNeeds {
    accepts: true,
    open_files: false,
    unlinks: false,
    renames: false,
    refused_sends: false,
};

const OPEN_FILES: ProbeNeeds = ProbeNeeds {
    accepts: false,
    open_files: true,
    ..ACCEPTS
};

#[test]
fn a_probe_follows_the_wish() {
    let (demand, calls) = start(Fake::default());
    assert_eq!(demand.report(), DemandReport::default());

    demand.follow(OPEN_FILES);

    let opens = ["security_file_open", "security_path_mknod"];
    assert_eq!(demand.report().attached, opens);
    demand.follow(OPEN_FILES);
    demand.follow(ProbeNeeds::default());
    assert_eq!(demand.report(), DemandReport::default());
    assert_eq!(
        *calls.lock().unwrap(),
        [
            Call::Attach(opens[0]),
            Call::Attach(opens[1]),
            Call::Release(opens[0]),
            Call::Release(opens[1]),
        ]
    );
}

#[test]
fn a_refused_probe_says_why_and_is_asked_again_with_the_next_wish() {
    let (demand, calls) = start(Fake {
        refuse: Some(("inet_csk_accept", false)),
        ..Fake::default()
    });

    demand.follow(ACCEPTS);
    demand.follow(ACCEPTS);

    let report = demand.report();
    assert_eq!(report.missing["inet_csk_accept"], "refused");
    assert!(report.attached.is_empty());
    assert_eq!(calls.lock().unwrap().len(), 2);
    demand.follow(ProbeNeeds::default());
    assert_eq!(demand.report(), DemandReport::default());
}

#[test]
fn a_function_the_kernel_lacks_is_not_missing_where_it_may_be_absent() {
    let (demand, _) = start(Fake {
        refuse: Some(("security_path_rmdir", true)),
        ..Fake::default()
    });

    demand.follow(ProbeNeeds {
        unlinks: true,
        accepts: false,
        ..ACCEPTS
    });

    let report = demand.report();
    assert_eq!(report.attached, ["security_path_unlink"]);
    assert!(report.missing.is_empty(), "{:?}", report.missing);
}

#[test]
fn a_slow_kernel_holds_a_wish_for_a_second_and_the_last_wish_counts() {
    let (fake, open) = gated();
    let (demand, calls) = start(fake);

    demand.follow(ACCEPTS);

    assert_eq!(demand.report().missing["inet_csk_accept"], STILL_ATTACHING);
    demand.follow(ProbeNeeds::default());
    assert_eq!(demand.report(), DemandReport::default());
    open.send(()).unwrap();
    // The answer to the old wish is taken off again.
    demand.follow(ProbeNeeds::default());
    assert_eq!(demand.report(), DemandReport::default());
    assert_eq!(
        *calls.lock().unwrap(),
        [
            Call::Attach("inet_csk_accept"),
            Call::Release("inet_csk_accept")
        ]
    );
}

#[test]
fn a_probe_attached_after_the_stop_is_taken_off_and_no_wish_counts_any_more() {
    let (fake, open) = gated();
    let (demand, calls) = start(fake);
    demand.follow(ACCEPTS);

    demand.stop();
    demand.follow(OPEN_FILES);
    open.send(()).unwrap();
    demand.stop();

    assert_eq!(demand.report(), DemandReport::default());
    assert_eq!(
        calls.lock().unwrap().last(),
        Some(&Call::Release("inet_csk_accept"))
    );
    assert_eq!(calls.lock().unwrap().len(), 2);
}

#[test]
fn a_probe_wanted_again_while_it_comes_off_is_attached_again() {
    let (open, gate) = mpsc::channel();
    let (demand, calls) = start(Fake {
        release_gate: Some(gate),
        ..Fake::default()
    });
    demand.follow(ACCEPTS);
    demand.follow(ProbeNeeds::default());

    demand.follow(ACCEPTS);

    assert_eq!(demand.report().missing["inet_csk_accept"], STILL_ATTACHING);
    open.send(()).unwrap();
    demand.follow(ACCEPTS);
    assert_eq!(demand.report().attached, ["inet_csk_accept"]);
    let attach = || Call::Attach("inet_csk_accept");
    assert_eq!(
        *calls.lock().unwrap(),
        [attach(), Call::Release("inet_csk_accept"), attach()]
    );
}

#[test]
fn a_probe_that_cannot_come_back_stays_until_the_stop() {
    let (demand, calls) = start(Fake {
        stays: Some("security_path_mknod"),
        ..Fake::default()
    });
    demand.follow(OPEN_FILES);

    demand.follow(ProbeNeeds::default());

    assert_eq!(demand.report().attached, ["security_path_mknod"]);
    demand.stop();
    assert!(demand.report().attached.is_empty());
    assert_eq!(
        calls.lock().unwrap().last(),
        Some(&Call::Release("security_path_mknod"))
    );
}

#[test]
fn exit_probes_stay_before_linux_5_13() {
    for release in ["4.18.0-553.el8.x86_64", "5.10.0-28-amd64", "5.12.19"] {
        assert!(exits_stay(release), "{release}");
    }
    for release in ["5.13.0", "5.15.0-91-generic", "6.8.0", "7.0", "odd"] {
        assert!(!exits_stay(release), "{release}");
    }
}
