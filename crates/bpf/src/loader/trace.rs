//! The trace object, and the BPF-LSM object on the protected set and the config of the trace object.

use std::{
    os::fd::AsFd,
    path::{Path, PathBuf},
};

use aya::{Btf, Ebpf, maps::MapData};

use super::{Need, Shared, chain, load_programs, open};
use crate::{
    DroppedProgram, KprobeTwins, LoadError, LoadReport, MapSizes, errno_of,
    map::map_data,
    probes::{self, KprobeSymbols, TRACE_PROBES, TraceProbe},
};

const EVENTS: &str = "trace_events";
/// What the LSM object reads of the trace object.
pub(super) const SHARED: [&str; 2] = ["trace_protected_tgids", "trace_config_map"];
const LSM_MAPS: [&str; 8] = [
    "wafio_lsm_ctl",
    "wafio_lsm_slots",
    "wafio_lsm_names",
    "wafio_lsm_paths",
    "wafio_lsm_stats",
    "wafio_lsm_arm_task",
    "wafio_lsm_arm_cgroup",
    "wafio_lsm_arm_until",
];

/// Handles of the maps the LSM object shares; they outlive [`Ebpf::take_map`].
pub(crate) type SharedMaps = Vec<(&'static str, MapData)>;

pub(crate) struct TraceObject {
    pub(crate) object: Ebpf,
    /// The probes that attach as kprobes, unless their twin was dropped.
    pub(crate) twins: KprobeSymbols,
    pub(crate) shared: SharedMaps,
    pub(crate) report: LoadReport,
}

fn trace_need(program: &str, twins: &KprobeSymbols) -> Need {
    if program == probes::MULTI_ONLY {
        return Need::Skip;
    }
    if program.starts_with("trace_ksys_") {
        let chosen = TRACE_PROBES
            .iter()
            .any(|probe| twins.contains_key(probe.name) && probe.twin_program() == program);
        // A twin nobody attaches stays out of the kernel; a refused one falls back to its tracepoint.
        return if chosen { Need::Optional } else { Need::Skip };
    }
    let optional = |probe: &TraceProbe| {
        (probe.optional && probe.program() == program) || probe.instead.contains(&program)
    };
    // Kernels without BTF have no functions to load a program for.
    if probes::kernel_function(program).is_some() || TRACE_PROBES.iter().any(optional) {
        Need::Optional
    } else {
        Need::Required
    }
}

pub(crate) fn load_trace(
    path: &Path,
    sizes: &MapSizes,
    twins: KprobeTwins,
) -> Result<TraceObject, LoadError> {
    let mut object = open(path, &sizes.maps, &[], None)?;
    let failed = |reason| LoadError::Maps {
        path: path.to_owned(),
        reason,
        errno: None,
    };
    if object.map(EVENTS).is_none() {
        return Err(failed(format!("map \"{EVENTS}\" not found in BPF object")));
    }
    let twins = match twins {
        KprobeTwins::Off => KprobeSymbols::new(),
        KprobeTwins::Auto => probes::kprobe_symbols(
            std::env::consts::ARCH,
            |program| object.program(program).is_some(),
            probes::tracepoint_copies_user,
        ),
    };
    let btf = Btf::from_sys_fs().ok();
    let dropped = load_programs(&mut object, btf.as_ref(), |program| {
        trace_need(program, &twins)
    })?;
    for DroppedProgram { name, reason } in &dropped {
        tracing::warn!("trace program {name} not loaded: {reason}");
    }
    let mut shared = SharedMaps::new();
    for name in SHARED {
        let Some(map) = object.map(name).and_then(map_data) else {
            continue;
        };
        let fd = map.fd().as_fd().try_clone_to_owned();
        let fd = fd.map_err(|error| failed(format!("map {name}: {error}")))?;
        let handle = MapData::from_fd(fd).map_err(|error| failed(chain(&error)))?;
        shared.push((name, handle));
    }
    Ok(TraceObject {
        object,
        twins,
        shared,
        report: LoadReport { dropped },
    })
}

/// Loads the LSM object and every program of it that the kernel accepts; the caller attaches them.
pub(crate) fn load_lsm(
    shared: &SharedMaps,
    path: &Path,
    pin_dir: &Path,
) -> Result<(Ebpf, Vec<DroppedProgram>), LoadError> {
    let failed = |reason| LoadError::Maps {
        path: path.to_owned(),
        reason,
        errno: None,
    };
    if shared.len() != SHARED.len() {
        let reason =
            "the trace object has no protected-process or config map, which the LSM programs need";
        return Err(failed(reason.to_owned()));
    }
    let maps = shared.iter().map(|(name, map)| (*name, map)).collect();
    let mut object = open(path, &[], &[], Some(Shared { maps, pin_dir }))?;
    if let Some(name) = SHARED.iter().find(|name| object.map(name).is_none()) {
        return Err(failed(format!("{} has no {name} map", path.display())));
    }
    if LSM_MAPS.iter().any(|name| object.map(name).is_none()) {
        return Err(failed(format!("{} lacks an LSM map", path.display())));
    }
    let btf = Btf::from_sys_fs().map_err(|error| LoadError::Parse {
        path: PathBuf::from("/sys/kernel/btf/vmlinux"),
        reason: chain(&error),
        errno: errno_of(&error),
    })?;
    let dropped = load_programs(&mut object, Some(&btf), |program| {
        if probes::lsm_hook(program).is_some() {
            Need::Optional
        } else {
            Need::Skip
        }
    })?;
    for DroppedProgram { name, reason } in &dropped {
        tracing::warn!("BPF-LSM program {name} not loaded: {reason}");
    }
    Ok((object, dropped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_chosen_twins_load_and_only_new_hooks_may_fail() {
        let twins = KprobeSymbols::from([("sys_enter_openat", "__x64_sys_openat".to_owned())]);
        for (program, need) in [
            ("trace_ksys_openat", Need::Optional),
            ("trace_ksys_execve", Need::Skip),
            ("trace_ksys_stray", Need::Skip),
            // The tracepoint of a chosen twin stays, for when the twin fails.
            ("trace_sys_enter_openat", Need::Required),
            ("trace_sys_enter_openat2", Need::Optional),
            ("trace_sys_exit_setuid", Need::Optional),
            ("trace_sched_process_fork", Need::Required),
            ("trace_raw_sendmsg", Need::Optional),
            ("trace_raw_sendmsg_multi", Need::Skip),
            ("trace_ia32_sys_functions", Need::Optional),
            ("trace_ipv4_sendmsg", Need::Optional),
            ("trace_exec_late", Need::Optional),
            ("a_program_of_no_probe", Need::Required),
        ] {
            assert_eq!(trace_need(program, &twins), need, "{program}");
        }
    }
}
