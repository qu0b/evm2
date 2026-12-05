//! Non-blocking bounded background worker and gzip OTLP/HTTP `/v1/metrics` exporter.

use crate::{
    metrics::{ElMetricsStore, ExporterHealth},
    otlp::{InstrumentationScope, Resource, encode_protobuf, kv_str, post_otlp_http},
    recorder::FrameTxMetricSample,
};
use std::sync::{
    Arc,
    atomic::Ordering,
    mpsc::{self, RecvTimeoutError, SyncSender, TrySendError},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

fn wall_unix_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64
}

/// Static configuration for [`ElTelemetryEmitter`].
#[derive(Clone, Debug)]
pub struct EmitterConfig {
    /// Operator-assigned logical node ID (`eth.node.id`).
    pub node_id: String,
    /// Service name (`service.name`, e.g. `"reth-el"`).
    pub service_name: String,
    /// Client version (`service.version`).
    pub service_version: String,
    /// Base OTLP/HTTP URL (e.g. `"http://127.0.0.1:4318"`). Metrics are posted to `/v1/metrics`.
    pub otlp_http_base_url: String,
    /// Enable gzip compression on OTLP HTTP bodies (default `true`).
    pub gzip: bool,
    /// HTTP export timeout.
    pub export_timeout: Duration,
    /// Background periodic export interval (default 15 s).
    pub export_interval: Duration,
    /// Bounded non-blocking channel capacity (default `4096`).
    pub queue_capacity: usize,
    /// Registry semantic-convention version echoed on the OTLP scope.
    pub registry_version: String,
    /// Optional chain/network metadata attached as OTLP resource attributes.
    pub chain_id: Option<u64>,
    pub network_name: Option<String>,
}

impl Default for EmitterConfig {
    fn default() -> Self {
        Self {
            node_id: "reth-el-local".to_owned(),
            service_name: "reth-el".to_owned(),
            service_version: "0.1.0".to_owned(),
            otlp_http_base_url: "http://127.0.0.1:4318".to_owned(),
            gzip: true,
            export_timeout: Duration::from_secs(5),
            export_interval: Duration::from_secs(15),
            queue_capacity: 4096,
            registry_version: "0.13.0".to_owned(),
            chain_id: None,
            network_name: None,
        }
    }
}

/// Non-frame baseline transaction summary for frame-vs-baseline metric comparison.
#[derive(Clone, Copy, Debug)]
pub struct BaselineTxSummary {
    pub path: &'static str,
    pub outcome: &'static str,
    pub exec_gas_used: u64,
    pub state_gas_used: u64,
    pub duration_ns: u64,
}

enum WorkerCommand {
    RecordFrameTx(FrameTxMetricSample),
    RecordBaselineTx(BaselineTxSummary),
    Flush(mpsc::SyncSender<()>),
    Shutdown(mpsc::SyncSender<()>),
}

/// Non-blocking handle to the `eth.el.*` cumulative OTLP metrics background worker.
#[derive(Debug)]
pub struct ElTelemetryEmitter {
    tx: SyncSender<WorkerCommand>,
    health: Arc<ExporterHealth>,
    worker: Option<JoinHandle<()>>,
}

impl ElTelemetryEmitter {
    /// Spawns the background metrics worker thread.
    pub fn start(cfg: EmitterConfig) -> Self {
        let start_unix_ns = wall_unix_ns();
        let instance_id = Uuid::new_v4().to_string();
        let health = Arc::new(ExporterHealth::default());
        let (tx, rx) = mpsc::sync_channel::<WorkerCommand>(cfg.queue_capacity.max(16));

        let worker_health = health.clone();
        let worker = thread::Builder::new()
            .name("eth-telemetry-el".to_owned())
            .spawn(move || run_worker(cfg, start_unix_ns, instance_id, worker_health, rx))
            .expect("spawn eth-telemetry-el worker");

        Self { tx, health, worker: Some(worker) }
    }

    /// Returns atomic exporter-health counters.
    pub fn health(&self) -> &Arc<ExporterHealth> {
        &self.health
    }

    /// Enqueues a frame transaction metric sample without blocking the EVM thread.
    pub fn record_frame_tx(&self, sample: FrameTxMetricSample) -> bool {
        self.try_send(WorkerCommand::RecordFrameTx(sample))
    }

    /// Enqueues a baseline non-frame transaction metric sample without blocking the EVM thread.
    pub fn record_baseline_tx(&self, summary: BaselineTxSummary) -> bool {
        self.try_send(WorkerCommand::RecordBaselineTx(summary))
    }

    fn try_send(&self, cmd: WorkerCommand) -> bool {
        match self.tx.try_send(cmd) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.health.observation_losses_total.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Synchronously flushes cumulative metrics to the configured OTLP/HTTP `/v1/metrics` endpoint.
    pub fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.tx.send(WorkerCommand::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }

    /// Flushes and shuts down the background worker cleanly.
    pub fn shutdown(mut self) {
        if let Some(handle) = self.worker.take() {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if self.tx.send(WorkerCommand::Shutdown(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
            let _ = handle.join();
        }
    }
}

impl Drop for ElTelemetryEmitter {
    fn drop(&mut self) {
        if let Some(handle) = self.worker.take() {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if self.tx.send(WorkerCommand::Shutdown(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
            let _ = handle.join();
        }
    }
}

fn run_worker(
    cfg: EmitterConfig,
    start_unix_ns: u64,
    instance_id: String,
    health: Arc<ExporterHealth>,
    rx: mpsc::Receiver<WorkerCommand>,
) {
    let mut metrics = ElMetricsStore::default();
    let metrics_url = format!("{}/v1/metrics", cfg.otlp_http_base_url.trim_end_matches('/'));

    let mut resource_attrs = vec![
        kv_str("eth.node.id", &cfg.node_id),
        kv_str("service.name", &cfg.service_name),
        kv_str("service.version", &cfg.service_version),
        kv_str("service.instance.id", &instance_id),
    ];
    if let Some(chain_id) = cfg.chain_id {
        resource_attrs.push(kv_str("eth.chain.id", chain_id.to_string()));
    }
    if let Some(ref network) = cfg.network_name {
        resource_attrs.push(kv_str("eth.network.name", network));
    }

    let resource = Resource { attributes: resource_attrs, dropped_attributes_count: 0 };
    let scope = InstrumentationScope {
        name: "eth.telemetry.el".to_owned(),
        version: cfg.registry_version.clone(),
        attributes: Vec::new(),
        dropped_attributes_count: 0,
    };

    loop {
        match rx.recv_timeout(cfg.export_interval) {
            Ok(WorkerCommand::RecordFrameTx(tx)) => ingest_frame_tx(&mut metrics, tx),
            Ok(WorkerCommand::RecordBaselineTx(btx)) => ingest_baseline_tx(&mut metrics, btx),
            Ok(WorkerCommand::Flush(ack)) => {
                flush_metrics(&cfg, &metrics_url, &resource, &scope, start_unix_ns, &metrics, &health);
                let _ = ack.send(());
            }
            Ok(WorkerCommand::Shutdown(ack)) => {
                flush_metrics(&cfg, &metrics_url, &resource, &scope, start_unix_ns, &metrics, &health);
                let _ = ack.send(());
                break;
            }
            Err(RecvTimeoutError::Timeout) => {
                flush_metrics(&cfg, &metrics_url, &resource, &scope, start_unix_ns, &metrics, &health);
            }
            Err(RecvTimeoutError::Disconnected) => {
                flush_metrics(&cfg, &metrics_url, &resource, &scope, start_unix_ns, &metrics, &health);
                break;
            }
        }
    }
}

fn ingest_frame_tx(metrics: &mut ElMetricsStore, tx: FrameTxMetricSample) {
    metrics.record_tx_duration(tx.path, "frame_0x06", tx.outcome, tx.duration_ns);
    if let Some(prefix_gas) = tx.prefix_exec_gas {
        metrics.record_prefix_gas(tx.path, tx.outcome, prefix_gas);
    }
    for f in tx.frames {
        if let Some(dur) = f.duration_ns {
            metrics.record_frame_duration(tx.path, f.mode, f.role, f.eval_path, f.status, dur);
            if f.verifier_scheme != "none" && matches!(f.verify_source, "computed" | "cache") {
                let v_out = if f.status == "success" { "valid" } else { "invalid" };
                metrics.record_verify_duration(tx.path, f.verifier_scheme, f.verify_source, v_out, dur);
            }
        }
        if let Some(eg) = f.exec_gas_used {
            metrics.add_gas_processed(tx.path, "frame_0x06", "execution", f.mode, eg);
        }
        if let Some(sg) = f.state_gas_used {
            metrics.add_gas_processed(tx.path, "frame_0x06", "state", f.mode, sg);
        }
    }
}

fn ingest_baseline_tx(metrics: &mut ElMetricsStore, btx: BaselineTxSummary) {
    metrics.record_tx_duration(btx.path, "baseline", btx.outcome, btx.duration_ns);
    metrics.add_gas_processed(btx.path, "baseline", "execution", "non_frame", btx.exec_gas_used);
    metrics.add_gas_processed(btx.path, "baseline", "state", "non_frame", btx.state_gas_used);
}

fn flush_metrics(
    cfg: &EmitterConfig,
    url: &str,
    resource: &Resource,
    scope: &InstrumentationScope,
    start_unix_ns: u64,
    metrics: &ElMetricsStore,
    health: &ExporterHealth,
) {
    let now = wall_unix_ns().max(start_unix_ns);
    let Some(req) = metrics.build_export_request(resource.clone(), scope.clone(), start_unix_ns, now)
    else {
        return;
    };
    match encode_protobuf(&req, cfg.gzip)
        .map_err(|e| e.to_string())
        .and_then(|body| post_otlp_http(url, &body, cfg.gzip, cfg.export_timeout))
    {
        Ok(status) if (200..300).contains(&status) => {}
        _ => {
            health.export_errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }
}
