//! Ring records, process directories and a pipeline on fake maps for the tests of this crate.

use std::{collections::BTreeMap, mem::offset_of, mem::size_of, path::PathBuf, sync::Arc};

use wafio_host_bpf::{
    HostMemory, MapSizes, MemorySource, ScaleSource, TraceAttachReport,
    abi::{TraceHeld, WafioEvent},
    fake::trace_maps,
};
use wafio_host_enforce::{EnforceSettings, Enforcer, KillOutcome, LsmState, Signals};
use wafio_host_enrich::{Containers, SocketList};
use wafio_host_protect::{Background, ProcessRef, ProtectSettings, ProtectedSet};
use wafio_host_trace_rules::{ForwardFilter, KillChain, StreamFilter, parse_kill_chains};

use crate::{
    TraceSettings, config,
    decode::Decoder,
    paths::ProcDirs,
    pipeline::{Arranged, Parts, Pipeline},
};

pub(crate) struct NoSignals;

impl Signals for NoSignals {
    fn kill(&self, _process: ProcessRef<'_>) -> KillOutcome {
        KillOutcome::Failed("a test sends no signal".into())
    }

    fn supported(&self) -> bool {
        false
    }
}

/// What a pipeline is made of, on maps that no kernel reads, and the refresh of the protected set, which ends when it
/// drops. Call inside a runtime.
pub(crate) fn parts() -> (Parts, Background) {
    let agent_pid = std::process::id();
    let fake = trace_maps();
    let (protect, background) =
        ProtectedSet::start(ProtectSettings::default(), fake.protect, agent_pid)
            .expect("a protected set");
    let settings = EnforceSettings {
        agent_pid,
        lsm: LsmState::Off,
        priority_ring: false,
    };
    let signals = Arc::new(NoSignals);
    let enforcer = Enforcer::new(fake.enforce, None, protect.clone(), signals, settings);
    let parts = Parts {
        maps: fake.runtime,
        enforcer,
        protect,
        containers: Containers::start(SocketList::default()).0,
        settings: TraceSettings {
            agent_pid,
            load: Default::default(),
            attach: TraceAttachReport {
                expected: 2,
                attached: vec!["sys_enter_openat".into()],
                ..TraceAttachReport::default()
            },
            demand: None,
            sizes: MapSizes {
                scale: 1.0,
                source: ScaleSource::Auto,
                memory: HostMemory {
                    bytes: 1 << 30,
                    source: MemorySource::Meminfo,
                },
                possible_cpus: 2,
                maps: Vec::new(),
                warning: None,
            },
        },
    };
    (parts, background)
}

pub(crate) fn pipeline_of(parts: Parts) -> Pipeline {
    let kernel = config::for_kernel(&config::initial(), parts.settings.agent_pid);
    Pipeline::new(parts, config::from_kernel(&kernel), Arranged::default())
}

pub(crate) fn pipeline() -> (Pipeline, Background) {
    let (parts, background) = parts();
    (pipeline_of(parts), background)
}

pub(crate) fn decoder() -> Decoder {
    Decoder::new(0, "boot".into(), Box::new(FakeDirs::default()))
}

/// Holds back what the process `quiet` does, under the rule `r-quiet`, and whatever the control plane would not store.
pub(crate) fn filter() -> StreamFilter {
    let message = r#"{"revision":6,"digest":"d8f837b62d19774eb979e19b02d64b2a","filter":{"rules":[{"id":"r-quiet","action":"suppress","conditions":[{"field":"comm","op":"eq","value":"quiet"}]}]}}"#;
    let filter = ForwardFilter::parse(message.as_bytes()).expect("a filter of this revision");
    StreamFilter::Active(Arc::new(filter))
}

/// One chain that kills a process which opens a file and then runs a program.
pub(crate) fn kill_chains() -> Vec<KillChain> {
    let message = br#"{"rules":[{"id":"open-exec","name":"Open_Exec","entity":"process","max_span":300000000000,"action":"kill","stages":[{"conditions":[{"field":"event_name","op":"eq","value":"openat"}]},{"within":60000000000,"conditions":[{"field":"event_name","op":"eq","value":"execve"}]}]}]}"#;
    parse_kill_chains(message).expect("a chain message").chains
}

/// The directories of one process, whatever pid is asked about.
#[derive(Default)]
pub(crate) struct FakeDirs {
    pub(crate) cwd: Option<String>,
    pub(crate) fds: BTreeMap<u32, String>,
}

impl ProcDirs for FakeDirs {
    fn cwd(&self, _pid: u32) -> Option<PathBuf> {
        self.cwd.as_ref().map(PathBuf::from)
    }

    fn fd(&self, _pid: u32, fd: u32) -> Option<PathBuf> {
        self.fds.get(&fd).map(PathBuf::from)
    }
}

/// A record as the kernel writes it: an info event of process 4242.
pub(crate) struct Record(Vec<u8>);

macro_rules! fields {
    ($($name:ident: $type:ty => $field:ident),* $(,)?) => {$(
        pub(crate) fn $name(&mut self, value: $type) -> &mut Self {
            self.put(offset_of!(WafioEvent, $field), &value.to_ne_bytes())
        }
    )*};
}

impl Record {
    pub(crate) fn new(kind: u32) -> Self {
        let mut record = Self(vec![0; size_of::<WafioEvent>()]);
        record.kind(kind).pid(4242).tid(4242).time(1);
        record
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn truncate(&mut self, length: usize) -> &mut Self {
        self.0.truncate(length);
        self
    }

    fields! {
        time: u64 => timestamp_ns,
        cgroup: u64 => cgroup_id,
        pid: u32 => pid,
        tid: u32 => tid,
        kind: u32 => event_type,
        severity: u32 => severity,
        flags: u32 => flags,
        return_value: i64 => ret_val,
        action: u32 => action,
        process_start: u64 => process_start_ns,
        proc_flags: u32 => proc_flags,
        detail: u32 => detail,
        aux: u32 => aux,
    }

    pub(crate) fn args(&mut self, region: &[u8]) -> &mut Self {
        self.put(offset_of!(WafioEvent, args), region)
    }

    pub(crate) fn address(&mut self, bytes: &[u8]) -> &mut Self {
        self.put(offset_of!(WafioEvent, addr), bytes)
    }

    /// The bytes after the event, as a record with the file an open reached has them.
    pub(crate) fn behind(&mut self, file: &[u8]) -> &mut Self {
        self.0.truncate(size_of::<WafioEvent>());
        self.0.extend_from_slice(file);
        self.0.resize(size_of::<TraceHeld>(), 0);
        self
    }

    pub(crate) fn signal(&mut self, attempted: u32, result: i32) -> &mut Self {
        self.put(
            offset_of!(WafioEvent, signal_attempted),
            &attempted.to_ne_bytes(),
        )
        .put(offset_of!(WafioEvent, signal_result), &result.to_ne_bytes())
    }

    pub(crate) fn filename(&mut self, name: &[u8]) -> &mut Self {
        self.text(offset_of!(WafioEvent, filename), 256, name)
    }

    pub(crate) fn comm(&mut self, name: &[u8]) -> &mut Self {
        self.text(offset_of!(WafioEvent, comm), 16, name)
    }

    fn text(&mut self, at: usize, room: usize, text: &[u8]) -> &mut Self {
        self.put(at, &vec![0; room]).put(at, text)
    }

    /// Writes nothing past the end of a truncated record.
    fn put(&mut self, at: usize, value: &[u8]) -> &mut Self {
        if let Some(slot) = self.0.get_mut(at..at + value.len()) {
            slot.copy_from_slice(value);
        }
        self
    }
}
