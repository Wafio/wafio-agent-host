//! The saved record: one JSON object, the same that older agents read and write.

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use wafio_host_model::Timestamp;

const VERSION: u32 = 1;
/// The endpoints the dataplane map holds; no more are read from a record.
pub(crate) const MAX_ENDPOINTS: usize = 16;

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Record {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    pub generation: i64,
    #[serde(default)]
    pub saved_at: Timestamp,
    /// The endpoints that completed a handshake, pinned again at the next start.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    control_plane: Vec<String>,
    /// The `ebpf_state` section as the control plane sent it.
    #[serde(rename = "ebpf_state")]
    pub state: Box<RawValue>,
}

impl Record {
    pub fn new(
        generation: i64,
        saved_at: Timestamp,
        verified: &[SocketAddr],
        state: &str,
    ) -> serde_json::Result<Self> {
        Ok(Self {
            version: VERSION,
            generation,
            saved_at,
            control_plane: texts(verified),
            state: RawValue::from_string(compact(state))?,
        })
    }

    /// `None` when the text is not a record this agent can restore.
    pub fn parse(text: &[u8]) -> Option<Self> {
        let record: Self = serde_json::from_slice(text).ok()?;
        // A state that is `null` or no object would win over an older record and then restore nothing.
        let usable = record.version == VERSION && record.state.get().starts_with('{');
        usable.then_some(record)
    }

    pub fn encode(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(self)
    }

    /// A higher generation, then a later save.
    pub fn newer_than(&self, other: &Self) -> bool {
        (self.generation, self.saved_at) > (other.generation, other.saved_at)
    }

    pub fn endpoints(&self) -> Vec<SocketAddr> {
        self.control_plane
            .iter()
            .filter_map(|text| text.parse::<SocketAddr>().ok())
            .filter(|endpoint| endpoint.port() != 0)
            .take(MAX_ENDPOINTS)
            .collect()
    }

    /// `true` when this changes the record.
    pub fn set_endpoints(&mut self, verified: &[SocketAddr]) -> bool {
        let next = texts(verified);
        let changed = self.control_plane != next;
        self.control_plane = next;
        changed
    }
}

fn texts(endpoints: &[SocketAddr]) -> Vec<String> {
    endpoints.iter().map(ToString::to_string).collect()
}

/// Valid JSON as older agents write it into the record: no space between tokens, and `<`, `>`, `&`, U+2028 and U+2029
/// escaped.
fn compact(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let (mut quoted, mut escaped) = (false, false);
    for c in json.chars() {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if !quoted && matches!(c, ' ' | '\t' | '\n' | '\r') {
            continue;
        }
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
    out
}
