use std::{sync::mpsc, time::Instant};

use super::*;

/// Does not stop before its channel closes.
struct Stuck(mpsc::Receiver<()>);

impl Work for Stuck {
    fn stop(self: Box<Self>) -> anyhow::Result<()> {
        let _ = self.0.recv();
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_part_that_hangs_does_not_hold_the_stop() {
    let (release, stuck) = mpsc::channel();
    let began = Instant::now();
    let limit = Duration::from_millis(50);
    detach("eBPF", Some(Box::new(Stuck(stuck))), limit).await;
    assert!(began.elapsed() < Duration::from_secs(5));
    drop(release);

    let never: JoinHandle<()> = tokio::spawn(std::future::pending());
    end("the control stream", Some(never), limit).await;
    assert!(began.elapsed() < Duration::from_secs(5));
}
