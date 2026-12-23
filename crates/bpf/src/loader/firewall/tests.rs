use super::*;

fn refused(name: &str) -> DroppedProgram {
    DroppedProgram {
        name: name.to_owned(),
        reason: "Invalid argument: back-edge".to_owned(),
    }
}

#[test]
fn each_family_takes_its_own_slot() {
    let mut set = Vec::new();

    let unfiltered = arm(&[], |slot, program| {
        set.push((slot, program.to_owned()));
        Ok(())
    });

    assert_eq!(unfiltered, []);
    assert_eq!(
        set,
        [
            (0, "wafio_xdp_v4".to_owned()),
            (1, "wafio_xdp_v6".to_owned())
        ]
    );
}

#[test]
fn a_slot_that_cannot_be_set_names_its_family_and_leaves_the_other_armed() {
    let mut set = Vec::new();

    let unfiltered = arm(&[], |slot, _| {
        set.push(slot);
        if slot == 0 {
            Err("Invalid argument".to_owned())
        } else {
            Ok(())
        }
    });

    assert_eq!(set, [0, 1]);
    let warnings: Vec<String> = unfiltered.iter().map(ToString::to_string).collect();
    assert_eq!(
        warnings,
        ["XDP does not filter IPv4: wafio_xdp_v4 is not armed (Invalid argument)"]
    );
}

#[test]
fn a_program_the_kernel_refused_is_never_set() {
    let mut set = Vec::new();

    let unfiltered = arm(&[refused("wafio_xdp_v6")], |slot, _| {
        set.push(slot);
        Ok(())
    });

    assert_eq!(set, [0]);
    assert_eq!(unfiltered.len(), 1);
    assert_eq!(unfiltered[0].family, "IPv6");
    assert_eq!(unfiltered[0].reason, "Invalid argument: back-edge");
}
