//! Lightweight `evm2` frame metrics recorder (`impl FrameTelemetrySink`).
//!
//! Performs only monotonic `Instant::now()` reads at transaction and frame boundaries and produces
//! compact [`FrameTxMetricSample`] values for the background OTLP metrics worker.

use alloy_consensus::TxEip8141;
use alloy_eips::eip8141::{
    EXPIRY_VERIFIER, Frame, FrameMode, FrameStatus, LEANSPHINCS_VERIFIER, P256_VERIFIER,
    SECP256K1_VERIFIER,
};
use alloy_primitives::Address;
use evm2::{
    evm::{
        FrameTransactionResult,
        frame_telemetry::{FrameDispatchInfo, FrameEvalPath, FrameTelemetrySink, FrameVerifySource},
    },
    interpreter::InstrStop,
    registry::HandlerError,
};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Per-frame metric sample emitted into `eth.el.frame.duration`, `eth.el.verify.duration`,
/// and `eth.el.gas.processed`.
#[derive(Clone, Copy, Debug)]
pub struct FrameMetricSample {
    pub mode: &'static str,
    pub role: &'static str,
    pub eval_path: &'static str,
    pub status: &'static str,
    pub verifier_scheme: &'static str,
    pub verify_source: &'static str,
    pub duration_ns: Option<u64>,
    pub exec_gas_used: Option<u64>,
    pub state_gas_used: Option<u64>,
}

/// Per-transaction metric sample emitted into `eth.el.tx.duration`,
/// `eth.el.validation_prefix.gas`, and per-frame metrics.
#[derive(Clone, Debug)]
pub struct FrameTxMetricSample {
    pub path: &'static str,
    pub outcome: &'static str,
    pub duration_ns: u64,
    pub prefix_exec_gas: Option<u64>,
    pub frames: Vec<FrameMetricSample>,
}

#[derive(Clone, Debug, Default)]
struct FrameScratch {
    start: Option<Instant>,
    end: Option<Instant>,
    dispatch: Option<FrameDispatchInfo>,
    stop: Option<InstrStop>,
    exec_gas_used: Option<u64>,
    state_gas_used: Option<u64>,
    payer_set: bool,
}

/// Captures metric samples for one `evm2` EIP-8141 transaction at a time.
#[derive(Debug)]
pub struct Evm2FrameRecorder {
    path: &'static str,
    tx_start: Option<Instant>,
    frame_result: Option<FrameTransactionResult>,
    scratch: Vec<FrameScratch>,
    completed: Option<FrameTxMetricSample>,
}

impl Evm2FrameRecorder {
    /// Creates a new recorder for the given execution `path` (e.g. `"block_exec"`).
    pub fn new(path: &'static str) -> Self {
        Self {
            path,
            tx_start: None,
            frame_result: None,
            scratch: Vec::with_capacity(8),
            completed: None,
        }
    }

    /// Configures the execution `path` before calling `evm.transact(...)`.
    pub fn prepare_tx(&mut self, path: &'static str) {
        self.path = path;
        self.completed = None;
    }

    /// Takes the completed metric sample after `evm.transact(...)` returns.
    pub fn take_sample(&mut self) -> Option<FrameTxMetricSample> {
        self.completed.take()
    }
}

impl FrameTelemetrySink for Evm2FrameRecorder {
    fn on_tx_start(&mut self, tx: &TxEip8141) {
        self.tx_start = Some(Instant::now());
        self.frame_result = None;
        self.scratch.clear();
        self.scratch.resize_with(tx.frames.len(), FrameScratch::default);
        self.completed = None;
    }

    fn on_frame_start(&mut self, index: usize, _frame: &Frame, _resolved_target: Address) {
        if let Some(slot) = self.scratch.get_mut(index) {
            slot.start = Some(Instant::now());
        }
    }

    fn on_frame_dispatch(&mut self, index: usize, info: FrameDispatchInfo) {
        if let Some(slot) = self.scratch.get_mut(index) {
            slot.dispatch = Some(info);
        }
    }

    fn on_frame_end(
        &mut self,
        index: usize,
        stop: InstrStop,
        exec_gas_used: u64,
        state_gas_used: u64,
        _approve_scope: u8,
        payer_set: bool,
    ) {
        let now = Instant::now();
        if let Some(slot) = self.scratch.get_mut(index) {
            slot.end = Some(now);
            slot.stop = Some(stop);
            slot.exec_gas_used = Some(exec_gas_used);
            slot.state_gas_used = Some(state_gas_used);
            slot.payer_set = payer_set;
        }
    }

    fn on_frames_end(
        &mut self,
        _tx: &TxEip8141,
        frame_result: Option<&FrameTransactionResult>,
        _error: Option<&HandlerError>,
    ) {
        if let Some(res) = frame_result {
            self.frame_result = Some(res.clone());
        }
    }

    fn on_tx_end(
        &mut self,
        tx: &TxEip8141,
        _tx_gas_used: Option<u64>,
        _state_gas_spent: Option<u64>,
        error: Option<&HandlerError>,
    ) {
        let now = Instant::now();
        let duration_ns = self.tx_start.map_or(0, |s| now.saturating_duration_since(s).as_nanos() as u64);

        let payer_idx: Option<usize> = if self.frame_result.is_some() {
            self.scratch.iter().position(|s| s.payer_set)
        } else {
            None
        };

        let mut frames = Vec::with_capacity(tx.frames.len());
        let mut any_reverted_body = false;

        for (i, frame) in tx.frames.iter().enumerate() {
            let slot = self.scratch.get(i);
            let resolved_target = frame.resolved_target(tx.sender);
            let mode = map_frame_mode(frame.mode);
            let verifier_scheme = map_verifier_scheme(frame, resolved_target);
            let dispatch = slot.and_then(|s| s.dispatch);

            let (status, eval_path, verify_source, duration_ns, exec_gas_used, state_gas_used, payer_set) =
                if let Some(fr) = self.frame_result.as_ref() {
                    if i >= fr.receipts.len() {
                        ("not_simulated", "not_executed", "not_applicable", None, None, None, false)
                    } else if fr.receipts[i].status == FrameStatus::SkippedAtomicBatch {
                        let receipt = &fr.receipts[i];
                        (
                            "skipped",
                            "not_executed",
                            "not_applicable",
                            None,
                            Some(receipt.gas_used.execution),
                            Some(receipt.gas_used.state),
                            false,
                        )
                    } else {
                        let receipt = &fr.receipts[i];
                        let is_rolled_back = fr.rolled_back.get(i).copied().unwrap_or(false);
                        let stop = fr.stops.get(i).copied().unwrap_or(InstrStop::Stop);
                        let status_str = if is_rolled_back {
                            if fr.assertion_failure.is_some() {
                                "assert_rolled_back"
                            } else {
                                "batch_rolled_back"
                            }
                        } else if receipt.status == FrameStatus::Success {
                            "success"
                        } else {
                            any_reverted_body = true;
                            if stop == InstrStop::Revert {
                                "reverted"
                            } else {
                                "exceptional_halt"
                            }
                        };
                        let (ep, vs) = map_dispatch(dispatch, verifier_scheme);
                        let dur = if ep == "stripped_aggregated" {
                            None
                        } else if let (Some(s), Some(e)) =
                            (slot.and_then(|x| x.start), slot.and_then(|x| x.end))
                        {
                            Some(e.saturating_duration_since(s).as_nanos() as u64)
                        } else {
                            None
                        };
                        let state_gas = if is_rolled_back { 0 } else { receipt.gas_used.state };
                        let ps = !is_rolled_back && payer_idx == Some(i);
                        (status_str, ep, vs, dur, Some(receipt.gas_used.execution), Some(state_gas), ps)
                    }
                } else if let Some(slot) = slot.filter(|s| s.start.is_some()) {
                    let stop = slot.stop.unwrap_or(InstrStop::Revert);
                    let status_str = if stop.is_success() {
                        "success"
                    } else if stop == InstrStop::Revert {
                        "reverted"
                    } else {
                        "exceptional_halt"
                    };
                    let (ep, vs) = map_dispatch(dispatch, verifier_scheme);
                    let dur = if ep == "stripped_aggregated" {
                        None
                    } else if let (Some(s), Some(e)) = (slot.start, slot.end) {
                        Some(e.saturating_duration_since(s).as_nanos() as u64)
                    } else {
                        None
                    };
                    (status_str, ep, vs, dur, slot.exec_gas_used, slot.state_gas_used, false)
                } else {
                    ("not_reached", "not_executed", "not_applicable", None, None, None, false)
                };

            let in_validation_prefix = payer_idx.is_some_and(|end| i <= end);
            let role = map_frame_role(frame, resolved_target, tx.sender, payer_set, in_validation_prefix);

            frames.push(FrameMetricSample {
                mode,
                role,
                eval_path,
                status,
                verifier_scheme,
                verify_source,
                duration_ns,
                exec_gas_used,
                state_gas_used,
            });
        }

        let outcome = if error.is_some() {
            if self.path.starts_with("mempool") { "rejected" } else { "invalid" }
        } else if let Some(fr) = self.frame_result.as_ref() {
            if fr.assertion_failure.is_some() {
                "valid"
            } else if any_reverted_body {
                "valid_reverted_body"
            } else {
                "valid"
            }
        } else {
            "error"
        };

        let prefix_exec_gas =
            payer_idx.map(|end| tx.frames[..=end].iter().map(|f| f.limits.execution).sum());

        self.completed = Some(FrameTxMetricSample {
            path: self.path,
            outcome,
            duration_ns,
            prefix_exec_gas,
            frames,
        });
    }
}

/// Thread-safe clonable wrapper around [`Evm2FrameRecorder`] so an [`evm2::Evm`] can own a clone
/// while the block executor calls `prepare_tx` / `take_sample`.
#[derive(Clone, Debug)]
pub struct SharedFrameRecorder(Arc<Mutex<Evm2FrameRecorder>>);

impl SharedFrameRecorder {
    /// Creates a new shared recorder for `path`.
    pub fn new(path: &'static str) -> Self {
        Self(Arc::new(Mutex::new(Evm2FrameRecorder::new(path))))
    }

    /// Configures per-tx execution `path` before executing the next transaction.
    pub fn prepare_tx(&self, path: &'static str) {
        self.0.lock().unwrap().prepare_tx(path);
    }

    /// Takes the completed metric sample after `evm.transact(...)` returns.
    pub fn take_sample(&self) -> Option<FrameTxMetricSample> {
        self.0.lock().unwrap().take_sample()
    }
}

impl FrameTelemetrySink for SharedFrameRecorder {
    fn on_tx_start(&mut self, tx: &TxEip8141) {
        self.0.lock().unwrap().on_tx_start(tx);
    }
    fn on_frame_start(&mut self, index: usize, frame: &Frame, resolved_target: Address) {
        self.0.lock().unwrap().on_frame_start(index, frame, resolved_target);
    }
    fn on_frame_dispatch(&mut self, index: usize, info: FrameDispatchInfo) {
        self.0.lock().unwrap().on_frame_dispatch(index, info);
    }
    fn on_frame_end(
        &mut self,
        index: usize,
        stop: InstrStop,
        exec_gas_used: u64,
        state_gas_used: u64,
        approve_scope: u8,
        payer_set: bool,
    ) {
        self.0
            .lock()
            .unwrap()
            .on_frame_end(index, stop, exec_gas_used, state_gas_used, approve_scope, payer_set);
    }
    fn on_frames_end(
        &mut self,
        tx: &TxEip8141,
        frame_result: Option<&FrameTransactionResult>,
        error: Option<&HandlerError>,
    ) {
        self.0.lock().unwrap().on_frames_end(tx, frame_result, error);
    }
    fn on_tx_end(
        &mut self,
        tx: &TxEip8141,
        tx_gas_used: Option<u64>,
        state_gas_spent: Option<u64>,
        error: Option<&HandlerError>,
    ) {
        self.0.lock().unwrap().on_tx_end(tx, tx_gas_used, state_gas_spent, error);
    }
}

fn map_frame_mode(mode: FrameMode) -> &'static str {
    match mode {
        FrameMode::Default => "default",
        FrameMode::Verify => "verify",
        FrameMode::Sender => "sender",
        FrameMode::Proof => "proof",
        FrameMode::Assert => "assert",
    }
}

fn map_verifier_scheme(frame: &Frame, target: Address) -> &'static str {
    if frame.mode != FrameMode::Proof {
        return "none";
    }
    if target == SECP256K1_VERIFIER {
        "secp256k1"
    } else if target == P256_VERIFIER {
        "p256"
    } else if target == LEANSPHINCS_VERIFIER {
        "leansphincs"
    } else {
        "contract_pure"
    }
}

fn map_dispatch(
    dispatch: Option<FrameDispatchInfo>,
    verifier_scheme: &'static str,
) -> (&'static str, &'static str) {
    let Some(d) = dispatch else {
        return ("evm", "not_applicable");
    };
    let ep = match d.eval_path {
        FrameEvalPath::Evm => "evm",
        FrameEvalPath::NativeVerifier => "native_verifier",
        FrameEvalPath::DefaultCode => "default_code",
        FrameEvalPath::StrippedAggregated => "stripped_aggregated",
        FrameEvalPath::NotExecuted => "not_executed",
    };
    let vs = match d.verify_source {
        FrameVerifySource::Computed => "computed",
        FrameVerifySource::Cache if verifier_scheme != "none" => "cache",
        FrameVerifySource::Cache => "not_applicable",
        FrameVerifySource::Batch => "batch",
        FrameVerifySource::StrippedAggregated => "stripped_aggregated",
        FrameVerifySource::NotApplicable => "not_applicable",
    };
    (ep, vs)
}

fn map_frame_role(
    frame: &Frame,
    target: Address,
    sender: Address,
    payer_set: bool,
    in_validation_prefix: bool,
) -> &'static str {
    match frame.mode {
        FrameMode::Proof => "proof",
        FrameMode::Assert => "assert",
        FrameMode::Verify => {
            if target == EXPIRY_VERIFIER {
                "expiry_verify"
            } else if payer_set {
                if target == sender { "self_verify" } else { "pay" }
            } else if target == sender {
                "self_verify"
            } else {
                "only_verify"
            }
        }
        FrameMode::Sender => "user_op",
        FrameMode::Default => {
            if in_validation_prefix {
                "deploy"
            } else {
                "post_op"
            }
        }
    }
}
