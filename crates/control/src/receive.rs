//! What the control plane sends: demand, filters, receipts and configuration bundles.

use std::sync::{Arc, PoisonError, atomic::Ordering};

use serde::Deserialize;
use serde_json::json;
use tokio::time::Instant;
use tokio_stream::StreamExt;
use wafio_host_proto::agent::v1::{
    BundleUpdate, CommandAck, ServerMessage, agent_message::Kind, server_message,
};
use wafio_host_trace_rules::{FilterState, ForwardFilter, StreamFilter};

use crate::{
    Compression,
    interfaces::off_task,
    stream::{Opening, Session, agent_name},
    tls::chain,
};

#[derive(Deserialize)]
struct Receipt {
    batch_id: String,
    #[serde(default)]
    process_accepted: bool,
}

impl Session<'_> {
    /// Until the control plane closes the stream, or it breaks.
    pub(crate) async fn receive(&self, opening: Opening) -> Result<(), String> {
        let mut inbound = opening.await.map_err(|status| chain(&status))?;
        self.agent.link.state().connected = true;
        let settings = &self.agent.settings;
        tracing::info!(
            "[ebpf-grpc] connected to {} as {:?}",
            settings.server,
            agent_name(settings)
        );
        while let Some(message) = inbound.next().await {
            let message = message.map_err(|status| chain(&status))?;
            self.handle(message).await?;
        }
        Ok(())
    }

    pub(crate) async fn handle(&self, message: ServerMessage) -> Result<(), String> {
        match message.kind {
            Some(server_message::Kind::Welcome(welcome)) => {
                tracing::info!(
                    "[ebpf-grpc] welcome: agent_id={} heartbeat={}s",
                    welcome.agent_id,
                    welcome.heartbeat_seconds
                );
                let proof = self
                    .welcome
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                if let Some(proof) = proof {
                    // Nothing waits for it in a test that drives a session by hand.
                    let _ = proof.send(());
                }
                self.report_security_data().await;
            }
            Some(server_message::Kind::Ping(_)) => self.heartbeat(Vec::new()).await,
            Some(server_message::Kind::Bundle(update)) => self.bundle(update).await?,
            // Key rotation and certificates are for other kinds of agent.
            _ => {}
        }
        Ok(())
    }

    /// Which data files the host has, for the dashboard.
    async fn report_security_data(&self) {
        let status = off_task(&self.agent.report, |report| report.security_data()).await;
        let status = status.unwrap_or_default();
        if status.is_empty() {
            return;
        }
        let ack = CommandAck {
            command_id: "secdata:status".into(),
            ok: true,
            error: String::from_utf8_lossy(&status).into_owned(),
            ..CommandAck::default()
        };
        self.send(Kind::Ack(ack)).await;
    }

    /// The telemetry ids are not acked; anything else is a configuration bundle.
    async fn bundle(&self, update: BundleUpdate) -> Result<(), String> {
        match update.command_id.as_str() {
            "telemetry:demand" => {
                let mut demand = self.demand();
                if demand.command(&update.bundle_json, Instant::now()) {
                    self.kick.notify_one();
                }
                if demand.gzip() {
                    self.agent.link.state().compression = Compression::Gzip;
                }
            }
            "trace:forward_filter" => self.forward_filter(&update.bundle_json).await,
            "trace:correlation" => {
                let chains = update.bundle_json;
                off_task(&self.agent.sink, move |sink| sink.kill_chains(&chains)).await;
            }
            "ebpf:telemetry:receipt" => {
                if let Ok(receipt) = serde_json::from_slice::<Receipt>(&update.bundle_json) {
                    self.agent.retention(|retention, _| {
                        retention.receipt(&receipt.batch_id, receipt.process_accepted);
                    });
                }
            }
            _ => self.apply(update).await?,
        }
        Ok(())
    }

    /// Not acked: the batches report the digest of the filter in force.
    async fn forward_filter(&self, message: &[u8]) {
        if self.stopping.load(Ordering::Relaxed) {
            return;
        }
        let filter = match ForwardFilter::parse(message) {
            Ok(filter) => StreamFilter::Active(Arc::new(filter)),
            Err(refused) => StreamFilter::Refused(refused),
        };
        self.note_filter((filter.state(), filter.digest().to_owned()));
        self.agent.set_filter(filter).await;
    }

    /// Logs a filter that differs from the one before.
    fn note_filter(&self, now: (FilterState, String)) {
        let mut held = self.filter.lock().unwrap_or_else(PoisonError::into_inner);
        if *held == now {
            return;
        }
        tracing::info!(
            "[ebpf-grpc] trace forward filter {} digest={:?}",
            json!(now.0).as_str().unwrap_or_default(),
            now.1
        );
        *held = now;
    }

    /// Applies a bundle and acks the result. The slow part goes right after, so
    /// that the applied generation and any refusal show without delay.
    async fn apply(&self, update: BundleUpdate) -> Result<(), String> {
        let sink = self.agent.sink.clone();
        let command_id = update.command_id.clone();
        // An apply writes maps and files; the loops keep sending meanwhile.
        let applied = tokio::task::spawn_blocking(move || {
            sink.apply(&command_id, update.generation, &update.bundle_json)
        })
        .await;
        let error = match applied {
            Ok(Ok(())) => None,
            Ok(Err(refusal)) => Some(refusal.to_string()),
            Err(failed) => Some(format!("apply failed: {failed}")),
        };
        let ack = CommandAck {
            command_id: update.command_id,
            ok: error.is_none(),
            error: error.unwrap_or_default(),
            ..CommandAck::default()
        };
        if !self.send(Kind::Ack(ack)).await {
            return Err("send bundle apply acknowledgement: the stream is closed".into());
        }
        if self.demand().kick_after_apply() {
            self.kick.notify_one();
        }
        Ok(())
    }
}
