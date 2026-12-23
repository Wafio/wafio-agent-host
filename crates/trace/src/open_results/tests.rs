use wafio_host_bpf::fake::{FakeMap, trace_maps};

use super::*;

#[test]
fn the_kernel_holds_opens_only_with_their_exit_probes() {
    let control = FakeMap::<u32, TraceOpenCtl>::array(1);
    let mut maps = trace_maps().runtime;
    maps.open_ctl = Some(control.clone().boxed());
    assert!(!arm(&mut maps, false));
    assert_eq!(control.entries()[0].1.defer, 0);
    assert!(arm(&mut maps, true));
    assert_eq!(control.entries()[0].1.defer, 1);
    maps.open_ctl = None;
    assert!(!arm(&mut maps, true));
}
