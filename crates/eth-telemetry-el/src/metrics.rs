//! Cumulative explicit-bucket OTLP metrics and atomic exporter-health counters.

use crate::otlp::{
    AGGREGATION_TEMPORALITY_CUMULATIVE, ExportMetricsServiceRequest, Histogram, HistogramDataPoint,
    InstrumentationScope, KeyValue, Metric, NumberDataPoint, Resource, ResourceMetrics,
    ScopeMetrics, Sum, kv_str, metric, number_data_point,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Pinned duration histogram bounds in seconds (`0.5 us` to `10 s`, 23 bounds).
pub const DURATION_BOUNDS_S: [f64; 23] = [
    0.000_000_5,
    0.000_001,
    0.000_002_5,
    0.000_005,
    0.000_01,
    0.000_025,
    0.000_05,
    0.000_1,
    0.000_15,
    0.000_25,
    0.000_5,
    0.001,
    0.002_5,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    10.0,
];

/// Pinned validation-prefix gas histogram bounds (`{gas}`, 14 bounds with exact edges at 100k & 300k).
pub const PREFIX_GAS_BOUNDS: [f64; 14] = [
    25_000.0,
    50_000.0,
    75_000.0,
    100_000.0,
    150_000.0,
    200_000.0,
    250_000.0,
    300_000.0,
    400_000.0,
    500_000.0,
    750_000.0,
    1_000_000.0,
    2_000_000.0,
    16_777_216.0,
];

/// Atomic sender-side exporter-health counters (never logs per drop).
#[derive(Debug, Default)]
pub struct ExporterHealth {
    /// Failed HTTP export calls.
    pub export_errors_total: AtomicU64,
    /// Pre-metric losses (MPSC queue full on EVM thread).
    pub observation_losses_total: AtomicU64,
}

impl ExporterHealth {
    /// Returns a snapshot of `(export_errors, observation_losses)`.
    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.export_errors_total.load(Ordering::Relaxed),
            self.observation_losses_total.load(Ordering::Relaxed),
        )
    }
}

#[derive(Clone, Debug)]
struct HistogramState {
    count: u64,
    sum: f64,
    min: f64,
    max: f64,
    bucket_counts: Vec<u64>,
}

impl HistogramState {
    fn new(num_bounds: usize) -> Self {
        Self {
            count: 0,
            sum: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            bucket_counts: vec![0; num_bounds + 1],
        }
    }

    fn observe(&mut self, value: f64, bounds: &[f64]) {
        self.count += 1;
        self.sum += value;
        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }
        let idx = bounds.iter().position(|&b| value <= b).unwrap_or(bounds.len());
        self.bucket_counts[idx] += 1;
    }

    fn to_data_point(
        &self,
        start_unix_ns: u64,
        now_unix_ns: u64,
        bounds: &[f64],
        attrs: Vec<KeyValue>,
    ) -> HistogramDataPoint {
        HistogramDataPoint {
            start_time_unix_nano: start_unix_ns,
            time_unix_nano: now_unix_ns,
            count: self.count,
            sum: Some(self.sum),
            bucket_counts: self.bucket_counts.clone(),
            explicit_bounds: bounds.to_vec(),
            attributes: attrs,
            flags: 0,
            min: (self.count > 0).then_some(self.min),
            max: (self.count > 0).then_some(self.max),
        }
    }
}

/// In-memory cumulative OTLP metric accumulator owned by the telemetry worker thread.
#[derive(Debug, Default)]
pub struct ElMetricsStore {
    frame_duration: BTreeMap<(&'static str, &'static str, &'static str, &'static str, &'static str), HistogramState>,
    verify_duration: BTreeMap<(&'static str, &'static str, &'static str, &'static str), HistogramState>,
    tx_duration: BTreeMap<(&'static str, &'static str, &'static str), HistogramState>,
    prefix_gas: BTreeMap<(&'static str, &'static str), HistogramState>,
    gas_processed: BTreeMap<(&'static str, &'static str, &'static str, &'static str), f64>,
}

impl ElMetricsStore {
    /// Records one executed frame duration (`eth.el.frame.duration`).
    pub fn record_frame_duration(
        &mut self,
        path: &'static str,
        mode: &'static str,
        role: &'static str,
        eval_path: &'static str,
        status: &'static str,
        duration_ns: u64,
    ) {
        let entry = self
            .frame_duration
            .entry((path, mode, role, eval_path, status))
            .or_insert_with(|| HistogramState::new(DURATION_BOUNDS_S.len()));
        entry.observe(duration_ns as f64 / 1e9, &DURATION_BOUNDS_S);
    }

    /// Records one cryptographic verification duration (`eth.el.verify.duration`).
    pub fn record_verify_duration(
        &mut self,
        path: &'static str,
        scheme: &'static str,
        source: &'static str,
        outcome: &'static str,
        duration_ns: u64,
    ) {
        let entry = self
            .verify_duration
            .entry((path, scheme, source, outcome))
            .or_insert_with(|| HistogramState::new(DURATION_BOUNDS_S.len()));
        entry.observe(duration_ns as f64 / 1e9, &DURATION_BOUNDS_S);
    }

    /// Records one transaction duration (`eth.el.tx.duration`).
    pub fn record_tx_duration(
        &mut self,
        path: &'static str,
        tx_type: &'static str,
        outcome: &'static str,
        duration_ns: u64,
    ) {
        let entry = self
            .tx_duration
            .entry((path, tx_type, outcome))
            .or_insert_with(|| HistogramState::new(DURATION_BOUNDS_S.len()));
        entry.observe(duration_ns as f64 / 1e9, &DURATION_BOUNDS_S);
    }

    /// Records one validation-prefix gas value (`eth.el.validation_prefix.gas`).
    pub fn record_prefix_gas(&mut self, path: &'static str, outcome: &'static str, gas: u64) {
        let entry = self
            .prefix_gas
            .entry((path, outcome))
            .or_insert_with(|| HistogramState::new(PREFIX_GAS_BOUNDS.len()));
        entry.observe(gas as f64, &PREFIX_GAS_BOUNDS);
    }

    /// Adds processed gas (`eth.el.gas.processed`, emitted as `Float64` `AsDouble`).
    pub fn add_gas_processed(
        &mut self,
        path: &'static str,
        tx_type: &'static str,
        dimension: &'static str,
        frame_mode: &'static str,
        gas: u64,
    ) {
        if gas == 0 {
            return;
        }
        *self.gas_processed.entry((path, tx_type, dimension, frame_mode)).or_insert(0.0) +=
            gas as f64;
    }

    /// Snapshots all active series into a standard OTLP `ExportMetricsServiceRequest`.
    pub fn build_export_request(
        &self,
        resource: Resource,
        scope: InstrumentationScope,
        start_unix_ns: u64,
        now_unix_ns: u64,
    ) -> Option<ExportMetricsServiceRequest> {
        let mut metrics = Vec::new();

        if !self.frame_duration.is_empty() {
            let dps = self
                .frame_duration
                .iter()
                .map(|(&(path, mode, role, eval_path, status), h)| {
                    h.to_data_point(
                        start_unix_ns,
                        now_unix_ns,
                        &DURATION_BOUNDS_S,
                        vec![
                            kv_str("eth.el.path", path),
                            kv_str("eth.el.frame.mode", mode),
                            kv_str("eth.el.frame.role", role),
                            kv_str("eth.el.frame.eval_path", eval_path),
                            kv_str("eth.el.frame.status", status),
                        ],
                    )
                })
                .collect();
            metrics.push(Metric {
                name: "eth.el.frame.duration".to_owned(),
                description: "Duration of executed EIP-8141 frames".to_owned(),
                unit: "s".to_owned(),
                data: Some(metric::Data::Histogram(Histogram {
                    data_points: dps,
                    aggregation_temporality: AGGREGATION_TEMPORALITY_CUMULATIVE,
                })),
            });
        }

        if !self.verify_duration.is_empty() {
            let dps = self
                .verify_duration
                .iter()
                .map(|(&(path, scheme, source, outcome), h)| {
                    h.to_data_point(
                        start_unix_ns,
                        now_unix_ns,
                        &DURATION_BOUNDS_S,
                        vec![
                            kv_str("eth.el.path", path),
                            kv_str("eth.el.verify.scheme", scheme),
                            kv_str("eth.el.verify.source", source),
                            kv_str("eth.el.outcome", outcome),
                        ],
                    )
                })
                .collect();
            metrics.push(Metric {
                name: "eth.el.verify.duration".to_owned(),
                description: "Duration of EIP-8141 PROOF and block-level PQ verifications"
                    .to_owned(),
                unit: "s".to_owned(),
                data: Some(metric::Data::Histogram(Histogram {
                    data_points: dps,
                    aggregation_temporality: AGGREGATION_TEMPORALITY_CUMULATIVE,
                })),
            });
        }

        if !self.tx_duration.is_empty() {
            let dps = self
                .tx_duration
                .iter()
                .map(|(&(path, tx_type, outcome), h)| {
                    h.to_data_point(
                        start_unix_ns,
                        now_unix_ns,
                        &DURATION_BOUNDS_S,
                        vec![
                            kv_str("eth.el.path", path),
                            kv_str("eth.el.tx.type", tx_type),
                            kv_str("eth.el.outcome", outcome),
                        ],
                    )
                })
                .collect();
            metrics.push(Metric {
                name: "eth.el.tx.duration".to_owned(),
                description: "Transaction processing duration comparing frame_0x06 vs baseline"
                    .to_owned(),
                unit: "s".to_owned(),
                data: Some(metric::Data::Histogram(Histogram {
                    data_points: dps,
                    aggregation_temporality: AGGREGATION_TEMPORALITY_CUMULATIVE,
                })),
            });
        }

        if !self.prefix_gas.is_empty() {
            let dps = self
                .prefix_gas
                .iter()
                .map(|(&(path, outcome), h)| {
                    h.to_data_point(
                        start_unix_ns,
                        now_unix_ns,
                        &PREFIX_GAS_BOUNDS,
                        vec![kv_str("eth.el.path", path), kv_str("eth.el.outcome", outcome)],
                    )
                })
                .collect();
            metrics.push(Metric {
                name: "eth.el.validation_prefix.gas".to_owned(),
                description: "Execution gas limit of EIP-8141 validation prefixes".to_owned(),
                unit: "{gas}".to_owned(),
                data: Some(metric::Data::Histogram(Histogram {
                    data_points: dps,
                    aggregation_temporality: AGGREGATION_TEMPORALITY_CUMULATIVE,
                })),
            });
        }

        if !self.gas_processed.is_empty() {
            let dps = self
                .gas_processed
                .iter()
                .map(|(&(path, tx_type, dim, mode), &val)| NumberDataPoint {
                    start_time_unix_nano: start_unix_ns,
                    time_unix_nano: now_unix_ns,
                    value: Some(number_data_point::Value::AsDouble(val)),
                    attributes: vec![
                        kv_str("eth.el.path", path),
                        kv_str("eth.el.tx.type", tx_type),
                        kv_str("eth.el.gas.dimension", dim),
                        kv_str("eth.el.frame.mode", mode),
                    ],
                    flags: 0,
                })
                .collect();
            metrics.push(Metric {
                name: "eth.el.gas.processed".to_owned(),
                description: "Cumulative gas processed per path, tx type, dimension, and mode"
                    .to_owned(),
                unit: "{gas}".to_owned(),
                data: Some(metric::Data::Sum(Sum {
                    data_points: dps,
                    aggregation_temporality: AGGREGATION_TEMPORALITY_CUMULATIVE,
                    is_monotonic: true,
                })),
            });
        }

        if metrics.is_empty() {
            return None;
        }

        Some(ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(resource),
                scope_metrics: vec![ScopeMetrics {
                    scope: Some(scope),
                    metrics,
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        })
    }
}
