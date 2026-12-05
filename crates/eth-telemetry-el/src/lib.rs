//! Reusable Rust metrics emitter for Ethereum `eth.el.*` EIP-8141 frame & verification telemetry.
//!
//! Exports the five cumulative OpenTelemetry metrics (`eth.el.frame.duration`,
//! `eth.el.verify.duration`, `eth.el.tx.duration`, `eth.el.validation_prefix.gas`,
//! `eth.el.gas.processed`) over OTLP/HTTP `/v1/metrics`.

pub mod emitter;
pub mod metrics;
pub mod otlp;
pub mod recorder;

pub use emitter::{BaselineTxSummary, ElTelemetryEmitter, EmitterConfig};
pub use metrics::{DURATION_BOUNDS_S, ElMetricsStore, ExporterHealth, PREFIX_GAS_BOUNDS};
pub use recorder::{Evm2FrameRecorder, FrameMetricSample, FrameTxMetricSample, SharedFrameRecorder};
