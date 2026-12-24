//! The layouts of this module against the BTF of the built objects, which is the layout the kernel programs use.

use std::{collections::BTreeMap, fs};

use crate::{
    abi::*,
    loader::{known_sections, tests::built_objects},
};

/// Every struct of this module and its C name.
const STRUCTS: [(Layout, &str); 43] = [
    (IpKey::LAYOUT, "ip_key"),
    (ConnKey::LAYOUT, "conn_key"),
    (CpEndpointKey::LAYOUT, "cp_endpoint_key"),
    (PerfEventData::LAYOUT, "perf_event_data"),
    (Prefix4Key::LAYOUT, "subnet_v4_key"),
    (Prefix6Key::LAYOUT, "subnet_v6_key"),
    (Prefix4Key::LAYOUT, "geo_cidr_v4_key"),
    (Prefix6Key::LAYOUT, "geo_cidr_v6_key"),
    (AllowScope::LAYOUT, "allow_scope"),
    (AllowVal::LAYOUT, "allow_val"),
    (BlockVal::LAYOUT, "block_val"),
    (IpListVal::LAYOUT, "ip_list_val"),
    (IpListVal::LAYOUT, "subnet_val"),
    (GlobalConfig::LAYOUT, "global_config"),
    (RateConfig::LAYOUT, "rate_config"),
    (RateState::LAYOUT, "rate_state"),
    (SynState::LAYOUT, "syn_state"),
    (ConnVal::LAYOUT, "conn_val"),
    (MetricsVal::LAYOUT, "metrics_val"),
    (GeoVal::LAYOUT, "geo_val"),
    (GeoCountryVal::LAYOUT, "geo_country_val"),
    (GeoConfig::LAYOUT, "geo_config"),
    (PortPolicyKey::LAYOUT, "port_policy_key"),
    (PortPolicyVal::LAYOUT, "port_policy_val"),
    (PortPolicyConfig::LAYOUT, "port_policy_config"),
    (PortScanConfig::LAYOUT, "portscan_config"),
    (PortScanState::LAYOUT, "port_scan_state"),
    (BandwidthState::LAYOUT, "bw_state"),
    (AnomalyConfig::LAYOUT, "anomaly_config"),
    (TraceConfig::LAYOUT, "trace_config"),
    (TraceEnforceRule::LAYOUT, "trace_enforce_rule"),
    (TracePriorityRule::LAYOUT, "trace_priority_rule"),
    (TracePriorityCtl::LAYOUT, "trace_priority_ctl"),
    (TraceOpenCtl::LAYOUT, "trace_open_ctl"),
    (WafioEvent::LAYOUT, "wafio_event"),
    (TraceHeld::LAYOUT, "trace_held"),
    (DeferredSignal::LAYOUT, "deferred_signal"),
    (ProtectedImageKey::LAYOUT, "protected_image_key"),
    (ProtectedImage::LAYOUT, "protected_image"),
    (LsmCtl::LAYOUT, "lsm_ctl"),
    (LsmSlot::LAYOUT, "lsm_slot"),
    (LsmArm::LAYOUT, "lsm_arm"),
    (LsmPathKey::LAYOUT, "lsm_path_key"),
];

/// Field names that are spelled out here.
const RENAMED: [(&str, &str); 5] = [
    ("sport", "src_port"),
    ("dport", "dst_port"),
    ("other_proto", "other_protocols"),
    ("evt", "event"),
    // The union at the end of `struct trace_held`.
    ("", "file"),
];

type Fields = Vec<(String, usize, usize)>;

struct Type<'a> {
    name: &'a str,
    kind: u32,
    /// The size of the type, or the type it refers to.
    size_or_type: u32,
    rest: &'a [u8],
    bitfields: bool,
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// The types of a BTF blob, by id.
fn types(btf: &[u8]) -> Vec<Type<'_>> {
    let header = word(btf, 4) as usize;
    let section = |offset: usize| {
        let start = header + word(btf, offset) as usize;
        &btf[start..start + word(btf, offset + 4) as usize]
    };
    let (mut records, strings) = (section(8), section(16));
    let name_at = |offset: u32| {
        let text = &strings[offset as usize..];
        let end = text.iter().position(|byte| *byte == 0).unwrap();
        std::str::from_utf8(&text[..end]).unwrap()
    };
    // Id 0 is `void`.
    let mut types = vec![Type {
        name: "",
        kind: 0,
        size_or_type: 0,
        rest: &[],
        bitfields: false,
    }];
    while !records.is_empty() {
        let info = word(records, 4);
        let (kind, count) = ((info >> 24) & 0x1f, (info & 0xffff) as usize);
        let extra = match kind {
            1 | 14 | 17 => 4,
            3 => 12,
            4 | 5 | 15 | 19 => count * 12,
            6 | 13 => count * 8,
            _ => 0,
        };
        types.push(Type {
            name: name_at(word(records, 0)),
            kind,
            size_or_type: word(records, 8),
            rest: &records[12..12 + extra],
            bitfields: info >> 31 == 1,
        });
        records = &records[12 + extra..];
    }
    types
}

fn size_of_type(types: &[Type<'_>], id: u32) -> usize {
    let record = &types[id as usize];
    match record.kind {
        1 | 4 | 5 | 6 | 16 | 19 => record.size_or_type as usize,
        2 => 8,
        3 => size_of_type(types, word(record.rest, 0)) * word(record.rest, 8) as usize,
        8..=11 | 18 => size_of_type(types, record.size_or_type),
        kind => panic!("a member of BTF kind {kind}"),
    }
}

fn is_padding(name: &str) -> bool {
    name.trim_start_matches('_') == "pad"
}

/// Every named struct of one object: size and fields without padding.
fn structs(btf: &[u8]) -> BTreeMap<String, (usize, Fields)> {
    let types = types(btf);
    let strings = {
        let header = word(btf, 4) as usize;
        &btf[header + word(btf, 16) as usize..]
    };
    let member_name = |offset: u32| {
        let text = &strings[offset as usize..];
        let end = text.iter().position(|byte| *byte == 0).unwrap();
        std::str::from_utf8(&text[..end]).unwrap()
    };
    types
        .iter()
        .filter(|record| record.kind == 4 && !record.name.is_empty())
        .map(|record| {
            let (members, _) = record.rest.as_chunks::<12>();
            let fields = members
                .iter()
                .map(|member| {
                    let bits = word(member, 8);
                    let bits = if record.bitfields {
                        bits & 0x00ff_ffff
                    } else {
                        bits
                    };
                    let name = member_name(word(member, 0));
                    let renamed = RENAMED.iter().find(|(c, _)| *c == name);
                    let name = renamed.map_or(name, |(_, rust)| rust);
                    let size = size_of_type(&types, word(member, 4));
                    (name.to_owned(), bits as usize / 8, size)
                })
                .filter(|(name, ..)| !is_padding(name))
                .collect();
            (
                record.name.to_owned(),
                (record.size_or_type as usize, fields),
            )
        })
        .collect()
}

#[test]
fn every_layout_matches_the_btf_of_the_objects() {
    let Some(objects) = built_objects() else {
        return;
    };
    let mut in_c = BTreeMap::new();
    for object in ["wafio_xdp.o", "wafio_tc.o", "wafio_trace.o", "wafio_lsm.o"] {
        let data = fs::read(objects.join(object)).unwrap();
        let btf = aya_obj::Object::parse(&known_sections(data))
            .unwrap()
            .btf
            .unwrap()
            .to_bytes();
        for (name, layout) in structs(&btf) {
            let first = in_c.entry(name.clone()).or_insert_with(|| layout.clone());
            // `struct trace_config` is declared twice.
            assert_eq!(*first, layout, "{name} differs between objects");
        }
    }
    for (layout, c_name) in STRUCTS {
        let (size, fields) = in_c
            .get(c_name)
            .unwrap_or_else(|| panic!("no object has struct {c_name}"));
        let ours: Fields = layout
            .fields
            .iter()
            .map(|&(name, offset, size)| (name.trim_start_matches("r#").to_owned(), offset, size))
            .filter(|(name, ..)| !is_padding(name))
            .collect();
        assert_eq!(layout.size, *size, "size of {}", layout.name);
        assert_eq!(&ours, fields, "fields of {}", layout.name);
    }
}

#[test]
fn every_struct_of_this_module_is_compared() {
    let sources = [
        include_str!("../firewall.rs"),
        include_str!("../trace.rs"),
        include_str!("../lsm.rs"),
    ];
    let declared = sources
        .iter()
        .flat_map(|source| source.lines())
        .filter_map(|line| line.strip_prefix("    struct "))
        .map(|rest| rest.split(':').next().unwrap());
    for name in declared {
        let compared = STRUCTS.iter().any(|(layout, _)| layout.name == name);
        assert!(compared, "{name} has no C name here");
    }
}
