//! Writes small mmdb files: a binary trie over address bits, then a section of typed values, then the metadata.

use std::{fs, net::IpAddr, path::Path};

pub enum Value {
    Text(&'static str),
    Map(Vec<(&'static str, Value)>),
    U16(u16),
    U32(u32),
    U64(u64),
    List(Vec<Value>),
}

fn encode(value: &Value, out: &mut Vec<u8>) {
    // Types up to 7 sit in the top bits of the first byte, the rest in a second byte.
    let mut head = |kind: u8, size: usize| {
        assert!(size < 29);
        match kind {
            ..8 => out.push(kind << 5 | size as u8),
            _ => out.extend([size as u8, kind - 7]),
        }
    };
    match value {
        Value::Text(text) => {
            head(2, text.len());
            out.extend(text.as_bytes());
        }
        Value::U16(number) => {
            head(5, 2);
            out.extend(number.to_be_bytes());
        }
        Value::U32(number) => {
            head(6, 4);
            out.extend(number.to_be_bytes());
        }
        Value::U64(number) => {
            head(9, 8);
            out.extend(number.to_be_bytes());
        }
        Value::Map(entries) => {
            head(7, entries.len());
            for (key, value) in entries {
                encode(&Value::Text(key), out);
                encode(value, out);
            }
        }
        Value::List(values) => {
            head(11, values.len());
            values.iter().for_each(|value| encode(value, out));
        }
    }
}

#[derive(Clone, Copy, Default)]
enum Record {
    #[default]
    Empty,
    Node(usize),
    Data(usize),
    /// The node the IPv4 addresses start at.
    Ipv4,
}

pub struct Mmdb {
    database_type: &'static str,
    ip_version: u16,
    nodes: Vec<[Record; 2]>,
    data: Vec<u8>,
}

impl Mmdb {
    pub fn new(database_type: &'static str, ip_version: u16) -> Self {
        Self {
            database_type,
            ip_version,
            nodes: vec![Default::default()],
            data: Vec::new(),
        }
    }

    /// The bits of `address/length` below the root. IPv4 sits under `::/96` in an IPv6 tree.
    fn path(&self, network: &str) -> Vec<usize> {
        let (address, length) = network.split_once('/').unwrap();
        let length: usize = length.parse().unwrap();
        let (bits, width) = match address.parse().unwrap() {
            IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
            IpAddr::V6(v6) => (u128::from(v6), 128),
        };
        let below = if self.ip_version == 6 && width == 32 {
            96
        } else {
            0
        };
        std::iter::repeat_n(0, below)
            .chain((0..length).map(|at| (bits >> (width - 1 - at) & 1) as usize))
            .collect()
    }

    fn set(&mut self, network: &str, record: Record) {
        let path = self.path(network);
        let (last, above) = path.split_last().unwrap();
        let mut node = 0;
        for &side in above {
            node = match self.nodes[node][side] {
                Record::Node(next) => next,
                _ => {
                    let next = self.nodes.len();
                    self.nodes.push(Default::default());
                    self.nodes[node][side] = Record::Node(next);
                    next
                }
            };
        }
        self.nodes[node][*last] = record;
    }

    pub fn record(mut self, network: &str, value: Value) -> Self {
        let at = self.data.len();
        encode(&value, &mut self.data);
        self.set(network, Record::Data(at));
        self
    }

    pub fn country(self, network: &str, code: &'static str) -> Self {
        let country = Value::Map(vec![("iso_code", Value::Text(code))]);
        self.record(network, Value::Map(vec![("country", country)]))
    }

    /// Makes `network` lead to the IPv4 addresses, as databases do for `::ffff:0:0/96`.
    pub fn alias_of_ipv4(mut self, network: &str) -> Self {
        self.set(network, Record::Ipv4);
        self
    }

    /// Makes `network` lead back to the root, which no sound tree does.
    pub fn cycle(mut self, network: &str) -> Self {
        self.set(network, Record::Node(0));
        self
    }

    pub fn write(&self, path: &Path) {
        let count = self.nodes.len();
        let ipv4 = (0..96).fold(0, |node, _| match self.nodes[node][0] {
            Record::Node(next) => next,
            _ => node,
        });
        let mut file = Vec::new();
        for record in self.nodes.iter().flatten() {
            let value = match *record {
                Record::Empty => count,
                Record::Node(node) => node,
                Record::Data(at) => count + 16 + at,
                Record::Ipv4 => ipv4,
            };
            file.extend(&(value as u32).to_be_bytes()[1..]);
        }
        file.extend([0; 16]);
        file.extend(&self.data);
        file.extend(b"\xab\xcd\xefMaxMind.com");
        let metadata = Value::Map(vec![
            ("binary_format_major_version", Value::U16(2)),
            ("binary_format_minor_version", Value::U16(0)),
            ("build_epoch", Value::U64(1)),
            ("database_type", Value::Text(self.database_type)),
            ("description", Value::Map(vec![("en", Value::Text("test"))])),
            ("ip_version", Value::U16(self.ip_version)),
            ("languages", Value::List(vec![Value::Text("en")])),
            ("node_count", Value::U32(count as u32)),
            ("record_size", Value::U16(24)),
        ]);
        encode(&metadata, &mut file);
        // By rename, so that a mapping of the old file keeps its data.
        let next = path.with_extension("next");
        fs::write(&next, file).unwrap();
        fs::rename(next, path).unwrap();
    }
}
