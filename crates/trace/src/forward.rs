//! Decides with the stream's filter whether an event goes to the send queue, and counts the ones held back.
//!
//! An event whose container is not known yet is left for the drain: `None` would tell the filter that it has none.
