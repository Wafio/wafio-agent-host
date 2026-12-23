//! Long strings are cut before a batch is encoded.

use std::sync::Arc;

use super::fakes::{event, record};
use crate::FastBatch;

const KEPT: usize = 2048 + "...[cut]...".len();

#[test]
fn long_strings_keep_their_start_and_their_end() {
    // Two bytes a character, so that both cuts fall inside one.
    let long = format!("/{}/shadow", "é".repeat(5000));
    let mut whole = event("sh");
    whole.filename = long.as_str().into();
    whole.args = "x".repeat(2048).into();
    whole.cwd = long.as_str().into();
    whole.description = long.clone().into();
    let mut batch = FastBatch {
        trace_events: vec![record(whole)],
        ..FastBatch::default()
    };
    let stored = Arc::clone(&batch.trace_events[0].event);
    batch.cut_long_strings();

    let sent = &batch.trace_events[0].event;
    for text in [&*sent.filename, &*sent.cwd, &*sent.description] {
        assert!(text.len() <= KEPT, "{}", text.len());
        assert!(
            text.starts_with("/é") && text.ends_with("é/shadow"),
            "{text}"
        );
        assert!(text.contains("é...[cut]...é"), "{text}");
    }
    assert_eq!(sent.args.len(), 2048);
    assert_eq!(&*stored.filename, long, "the trace store keeps it whole");
}
