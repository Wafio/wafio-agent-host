use std::os::fd::AsFd;

use super::*;

/// One interface: its qdisc and the filters of its two hooks.
struct Interface {
    qdisc: Qdisc,
    filters: Vec<(Hook, Filter)>,
    /// The program the next added filter runs.
    program_id: u32,
    refuse_add: Option<Hook>,
    hide_added: bool,
    fail_listing: bool,
    /// A hook with a filter the decoder cannot read, so it is in no listing.
    unreadable: Option<Hook>,
}

impl Interface {
    fn new(qdisc: Qdisc) -> Self {
        Self {
            qdisc,
            filters: Vec::new(),
            program_id: 0,
            refuse_add: None,
            hide_added: false,
            fail_listing: false,
            unreadable: None,
        }
    }

    fn names(&self) -> Vec<&str> {
        self.filters
            .iter()
            .map(|(_, filter)| filter.name.as_deref().unwrap_or("?"))
            .collect()
    }
}

impl Clsact for Interface {
    fn qdisc(&mut self) -> io::Result<Qdisc> {
        Ok(self.qdisc.clone())
    }

    fn add_qdisc(&mut self) -> io::Result<()> {
        self.qdisc = Qdisc::Clsact;
        Ok(())
    }

    fn remove_qdisc(&mut self) -> io::Result<()> {
        self.qdisc = Qdisc::Absent;
        self.filters.clear();
        Ok(())
    }

    fn filters(&mut self, hook: Hook) -> io::Result<Vec<Filter>> {
        if self.fail_listing {
            return Err(io::Error::other("no buffer"));
        }
        let here = self.filters.iter().filter(|(at, _)| *at == hook);
        Ok(here.map(|(_, filter)| filter.clone()).collect())
    }

    fn has_filters(&mut self, hook: Hook) -> io::Result<bool> {
        Ok(self.unreadable == Some(hook) || !self.filters(hook)?.is_empty())
    }

    fn add_filter(&mut self, hook: Hook, filter: &NewFilter<'_>) -> io::Result<()> {
        let taken = self
            .filters
            .iter()
            .any(|(at, there)| *at == hook && there.handle == filter.handle);
        if taken || self.refuse_add == Some(hook) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if !self.hide_added {
            let added = listed(filter.handle, filter.priority, filter.name, self.program_id);
            self.filters.push((hook, added));
        }
        Ok(())
    }

    fn remove_filter(&mut self, hook: Hook, filter: &Filter) -> io::Result<()> {
        self.filters
            .retain(|(at, there)| *at != hook || there != filter);
        Ok(())
    }
}

fn listed(handle: u32, priority: u16, name: &str, program_id: u32) -> Filter {
    Filter {
        handle,
        info: u32::from(priority) << 16,
        name: Some(name.to_owned()),
        program_id: Some(program_id),
    }
}

fn attach_both(run: &mut Legacy, interface: &mut Interface) -> Result<(), String> {
    for (side, program_id) in [(INGRESS, 11), (EGRESS, 12)] {
        let stdin = std::io::stdin();
        interface.program_id = program_id;
        run.attach(interface, side, stdin.as_fd(), program_id)
            .map_err(|refused| refused.reason)?;
    }
    Ok(())
}

#[test]
fn a_run_removes_its_filters_and_the_qdisc_it_added() {
    let mut interface = Interface::new(Qdisc::Absent);
    let mut run = Legacy::default();

    attach_both(&mut run, &mut interface).unwrap();
    assert_eq!(interface.names(), ["wafio_ingress", "wafio_egress"]);
    run.detach(&mut interface).unwrap();

    assert_eq!(interface.names(), [""; 0]);
    assert_eq!(interface.qdisc, Qdisc::Absent);
}

#[test]
fn a_foreign_filter_survives_and_keeps_the_qdisc() {
    let mut interface = Interface::new(Qdisc::Absent);
    let mut run = Legacy::default();
    attach_both(&mut run, &mut interface).unwrap();
    let foreign = listed(0x1234, 2, "foreign_test", 5);
    interface.filters.push((Hook::Ingress, foreign));

    run.detach(&mut interface).unwrap();

    assert_eq!(interface.names(), ["foreign_test"]);
    assert_eq!(interface.qdisc, Qdisc::Clsact);
}

#[test]
fn a_filter_that_cannot_be_read_still_keeps_the_qdisc() {
    let mut interface = Interface::new(Qdisc::Absent);
    let mut run = Legacy::default();
    attach_both(&mut run, &mut interface).unwrap();
    interface.unreadable = Some(Hook::Egress);

    run.detach(&mut interface).unwrap();

    assert_eq!(interface.qdisc, Qdisc::Clsact);
}

#[test]
fn a_qdisc_that_was_there_stays() {
    let mut interface = Interface::new(Qdisc::Clsact);
    let mut run = Legacy::default();
    attach_both(&mut run, &mut interface).unwrap();

    run.detach(&mut interface).unwrap();

    assert_eq!(interface.names(), [""; 0]);
    assert_eq!(interface.qdisc, Qdisc::Clsact);
}

#[test]
fn an_ingress_qdisc_prevents_the_attach_and_is_left_alone() {
    let mut interface = Interface::new(Qdisc::Other("ingress".to_owned()));
    let mut run = Legacy::default();

    let error = attach_both(&mut run, &mut interface).unwrap_err();

    assert_eq!(error, "existing ingress qdisc \"ingress\" prevents clsact");
    assert!(run.is_empty());
    assert_eq!(interface.qdisc, Qdisc::Other("ingress".to_owned()));
}

#[test]
fn the_filters_of_a_killed_run_give_way() {
    let mut interface = Interface::new(Qdisc::Clsact);
    for (hook, side) in [(Hook::Ingress, INGRESS), (Hook::Egress, EGRESS)] {
        let old = listed(side.handle, 7, "wafio_old_release", 3);
        interface.filters.push((hook, old));
    }
    // Same handle, another owner: never ours to remove.
    let theirs = listed(INGRESS.handle, 4, "theirs", 4);
    interface.filters.push((Hook::Egress, theirs));
    let mut run = Legacy::default();

    attach_both(&mut run, &mut interface).unwrap();

    assert_eq!(
        interface.names(),
        ["theirs", "wafio_ingress", "wafio_egress"]
    );
}

#[test]
fn a_filter_that_changed_hands_is_not_removed() {
    let mut interface = Interface::new(Qdisc::Clsact);
    let mut run = Legacy::default();
    attach_both(&mut run, &mut interface).unwrap();
    // Another agent took over: the same name and handle run its own programs.
    for (_, filter) in &mut interface.filters {
        filter.program_id = Some(99);
    }

    run.detach(&mut interface).unwrap();

    assert_eq!(interface.names(), ["wafio_ingress", "wafio_egress"]);
}

#[test]
fn a_failed_second_hook_leaves_the_first_to_be_removed() {
    let mut interface = Interface::new(Qdisc::Absent);
    interface.refuse_add = Some(Hook::Egress);
    let mut run = Legacy::default();

    let error = attach_both(&mut run, &mut interface).unwrap_err();
    assert!(error.starts_with("add wafio_egress filter: "), "{error}");
    run.detach(&mut interface).unwrap();

    assert_eq!(interface.names(), [""; 0]);
    assert_eq!(interface.qdisc, Qdisc::Absent);
}

#[test]
fn a_filter_the_kernel_does_not_list_is_an_error() {
    let mut interface = Interface::new(Qdisc::Clsact);
    interface.hide_added = true;
    let mut run = Legacy::default();

    let error = attach_both(&mut run, &mut interface).unwrap_err();

    assert_eq!(error, "wafio_ingress filter not visible after attach");
    assert!(!run.is_empty());
}

#[test]
fn a_listing_that_fails_after_the_add_says_why() {
    let mut interface = Interface::new(Qdisc::Clsact);
    interface.fail_listing = true;
    let mut run = Legacy::default();

    let error = attach_both(&mut run, &mut interface).unwrap_err();

    assert_eq!(error, "list wafio_ingress filters after attach: no buffer");
    assert!(!run.is_empty());
}

#[test]
fn a_hook_is_held_while_its_filter_is_listed() {
    let mut interface = Interface::new(Qdisc::Clsact);
    let mut run = Legacy::default();
    attach_both(&mut run, &mut interface).unwrap();
    let both = TcHooks {
        ingress: true,
        egress: true,
    };
    assert_eq!(run.hooks(&mut interface).unwrap(), both);

    interface.filters.retain(|(at, _)| *at != Hook::Egress);
    let ingress_only = TcHooks {
        ingress: true,
        egress: false,
    };
    assert_eq!(run.hooks(&mut interface).unwrap(), ingress_only);

    interface.fail_listing = true;
    assert!(run.hooks(&mut interface).is_err());
    // TCX links are not listed here.
    assert_eq!(Legacy::default().hooks(&mut interface).unwrap(), both);
}

#[test]
fn a_filter_of_someone_else_on_our_handle_is_named() {
    let mut interface = Interface::new(Qdisc::Clsact);
    let theirs = listed(INGRESS.handle, 4, "theirs", 9);
    interface.filters.push((Hook::Ingress, theirs));

    let error = attach_both(&mut Legacy::default(), &mut interface).unwrap_err();

    assert!(
        error.starts_with("add wafio_ingress filter: held by filter \"theirs\" (program id 9): "),
        "{error}"
    );
}

#[test]
fn a_filter_that_is_gone_is_forgotten_and_one_that_cannot_be_listed_is_not() {
    let mut interface = Interface::new(Qdisc::Clsact);
    let mut run = Legacy::default();
    attach_both(&mut run, &mut interface).unwrap();
    interface.filters.retain(|(at, _)| *at != Hook::Egress);

    interface.fail_listing = true;
    run.forget_gone(&mut interface);
    assert!(run.has(INGRESS) && run.has(EGRESS));

    interface.fail_listing = false;
    run.forget_gone(&mut interface);
    assert!(run.has(INGRESS) && !run.has(EGRESS));
}
