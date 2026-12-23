//! The encodings of a telemetry batch.

pub(crate) mod gzip_member;
mod json;

use wafio_host_proto::agent::v1::CommandAck;

pub(crate) use json::Payload;

const COMMAND_ID: &str = "ebpf:telemetry:v2";

/// The message that carries one batch; true when its gzip member had to be padded.
/// Plain JSON travels in `error`, a gzip member in `payload`.
pub(crate) fn telemetry_ack(body: &str, gzip: bool) -> (CommandAck, bool) {
    let mut ack = CommandAck {
        command_id: COMMAND_ID.into(),
        ok: true,
        ..CommandAck::default()
    };
    match gzip.then(|| gzip_member::encode(body.as_bytes())).flatten() {
        Some(member) => {
            ack.payload = member.bytes;
            (ack, member.padded)
        }
        None => {
            ack.error = body.into();
            (ack, false)
        }
    }
}
