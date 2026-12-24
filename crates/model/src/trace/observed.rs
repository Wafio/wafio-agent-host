//! An event as the trace hands it to the policies and the kill chains.

use super::TraceEvent;

/// What the ring record says of an event and the event does not. Neither sent nor stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventMarks {
    /// The `CALL_*` of the trace object behind the event, 0 for a call its kind always stood for.
    pub call: u32,
    /// The kernel recorded the directory of a relative path during the call.
    pub directory: bool,
    /// The new path of a rename did not fit.
    pub args_cut: bool,
    /// The path of the opened file is not known.
    pub nameless: bool,
    /// The call was made in a user namespace and gives no right on the host.
    pub no_host_right: bool,
    /// The file an open reached; empty when it is not known or the one in `filename`.
    pub reached: Box<str>,
    /// When an open returned, since boot; 0 when the record does not say.
    pub returned_ns: u64,
}

/// The event as policies with standard coverage and kill chains see it: they match what they matched when they were
/// written.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum StandardView {
    #[default]
    Same,
    /// A call its kind did not stand for then.
    Hidden,
    /// With the paths and the severity it had then.
    Changed(Box<TraceEvent>),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Observed {
    pub event: TraceEvent,
    pub marks: EventMarks,
    pub standard: StandardView,
}

impl Observed {
    /// The kernel time a Kill policy or a chain judges the event by. An open that waited, as on a FIFO, worked when it
    /// returned.
    pub fn judged_at(&self) -> u64 {
        self.event.monotonic_ns.max(self.marks.returned_ns)
    }

    pub fn standard(&self) -> Option<&TraceEvent> {
        match &self.standard {
            StandardView::Same => Some(&self.event),
            StandardView::Hidden => None,
            StandardView::Changed(event) => Some(event),
        }
    }
}

/// A record without marks.
impl From<TraceEvent> for Observed {
    fn from(event: TraceEvent) -> Self {
        Self {
            event,
            ..Self::default()
        }
    }
}
