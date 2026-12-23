//! Which control plane address stays pinned and saved, and in what order they are dialed.

use std::{net::SocketAddr, sync::Arc};

use super::fakes::{Sink, lock, settings};
use crate::{
    dial::{Dialer, dial_order},
    endpoint::MAX_ENDPOINTS,
    stream::Dial,
};

fn ends<const N: usize>(last: [u8; N]) -> [SocketAddr; N] {
    last.map(|last| SocketAddr::from(([192, 0, 2, last], 9090)))
}

#[tokio::test]
async fn the_proven_address_survives_another_dns_answer() {
    let sink = Arc::new(Sink::default());
    let mut dialer = Dialer::new(&settings(), sink.clone()).expect("settings");
    let [ours, forged, second] = ends([9, 66, 20]);
    let saved = || lock(&sink.verified).clone();
    // Nothing proven, nothing saved.
    assert_eq!(dialer.refresh(vec![ours]).await, [ours]);
    assert_eq!(saved(), []);
    dialer.current = Some(ours);
    dialer.welcomed().await;
    assert_eq!(saved(), [ours]);

    dialer.current = None;
    assert_eq!(dialer.refresh(vec![forged]).await, [forged, ours]);
    // A stream that was dialled by name proves no address.
    dialer.welcomed().await;
    assert_eq!(saved(), [ours]);

    // The control plane moved and answered on the new address.
    dialer.current = Some(forged);
    dialer.welcomed().await;
    assert_eq!(saved(), [forged]);
    assert_eq!(dialer.refresh(vec![forged]).await, [forged]);

    // Two addresses of one control plane are both kept for a start without DNS.
    dialer.refresh(vec![second, forged]).await;
    assert_eq!(saved(), [forged, second]);

    let full: Vec<_> = (100..116).map(|last| ends([last])[0]).collect();
    let pinned = dialer.refresh(full).await;
    assert_eq!(
        (pinned.len(), pinned.last()),
        (MAX_ENDPOINTS, Some(&forged))
    );
}

#[test]
fn the_proven_address_is_dialled_first_while_the_answer_names_it() {
    let [a, b, c] = ends([1, 2, 3]);
    let order = |proven, answer: Option<&[SocketAddr]>, attempt| {
        dial_order(vec![a, b, c], proven, answer, attempt)
    };
    // Each attempt without a welcome starts one address later.
    for (attempt, want) in [[c, a, b], [a, b, c], [b, c, a], [c, a, b]]
        .into_iter()
        .enumerate()
    {
        assert_eq!(order(Some(c), None, attempt), want);
    }
    // The answer moved on: its order first.
    for (attempt, want) in [[a, b, c], [b, c, a], [c, a, b]].into_iter().enumerate() {
        assert_eq!(order(Some(c), Some(&[a, b]), attempt), want);
    }
    assert_eq!(order(Some(c), Some(&[a, c]), 0), [c, a, b]);
    assert_eq!(order(None, None, 0), [a, b, c]);
}
