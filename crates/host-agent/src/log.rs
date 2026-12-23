//! Plain lines on stderr, as journald and the operators' searches expect them.

#[cfg(test)]
mod tests;
mod zone;

use std::{
    fmt,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use tracing::{Event, Level, Subscriber};
use tracing_subscriber::{
    fmt::{FmtContext, FormatEvent, FormatFields, format::Writer},
    registry::LookupSpan,
};

pub(crate) use zone::{LocalTime, Zone};

/// Operators search by these marks. They go by the module that logs, so a library needs none in its messages.
const MARKS: [(&str, &str); 6] = [
    ("wafio_host_firewall", "[ebpf] "),
    ("wafio_host_bpf::firewall_program", "[ebpf] "),
    ("wafio_host_bpf::loader::firewall", "[ebpf] "),
    ("wafio_host_bpf::loader::trace", "[trace] "),
    ("wafio_host_bpf::trace_", "[trace] "),
    ("wafio_host_enforce", "[trace] "),
];

/// Nothing for a message that carries its own mark.
fn mark(target: &str, message: &str) -> &'static str {
    if message.starts_with('[') {
        return "";
    }
    MARKS
        .iter()
        .find(|(module, _)| target.starts_with(module))
        .map_or("", |(_, mark)| mark)
}

/// The time and the message, without level or target: the messages say WARNING themselves.
struct Plain(Zone);

impl<S, N> FormatEvent<S, N> for Plain
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        context: &FmtContext<'_, S, N>,
        mut line: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut message = String::new();
        context
            .field_format()
            .format_fields(Writer::new(&mut message), event)?;
        let mark = mark(event.metadata().target(), &message);
        writeln!(line, "{} {mark}{message}", self.0.local(unix_now()))
    }
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as i64)
}

pub(crate) fn init(zone_file: Option<PathBuf>) {
    let zone = Zone::load(zone_file.as_deref());
    // Fails only when a subscriber is installed already, which then stays.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(Level::INFO)
        .event_format(Plain(zone))
        .try_init();
}
