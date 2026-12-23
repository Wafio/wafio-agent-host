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
        write!(line, "{} ", self.0.local(unix_now()))?;
        context.field_format().format_fields(line.by_ref(), event)?;
        writeln!(line)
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
