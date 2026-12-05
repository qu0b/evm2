//! Zero-overhead opt-in telemetry sink for EIP-8141 frame transaction execution.
//!
//! Unlike [`crate::evm::inspector::Inspector`], this hook runs only at transaction and frame
//! boundaries (never on inner opcodes or calls), keeping `no_std` compatibility and zero hot-path
//! overhead when disabled.

use crate::{
    ethereum::eip8141::FrameGas,
    evm::FrameTransactionResult,
    interpreter::InstrStop,
    registry::HandlerError,
};
use alloy_consensus::TxEip8141;
use alloy_eips::eip8141::Frame;
use alloy_primitives::{Address, B256};

/// Evaluation mechanism used to execute a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameEvalPath {
    /// Executed through the EVM bytecode interpreter.
    Evm,
    /// Executed natively by a protocol verifier (`0x81a1..0x81a3`) or native precompile.
    NativeVerifier,
    /// Executed via default-code semantics (empty code hash).
    DefaultCode,
    /// Proof frame stripped and covered by a block-level aggregate proof.
    StrippedAggregated,
    /// Frame was not executed (skipped, unreached, or not simulated).
    NotExecuted,
}

/// Provenance of a verification check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameVerifySource {
    /// Cryptographic verification ran during this attempt.
    Computed,
    /// Reused a prior accepted verification result (e.g. memoized native proof).
    Cache,
    /// Verified as part of an inseparable batch call.
    Batch,
    /// Stripped and verified via a block-level EIP-8288 aggregate proof.
    StrippedAggregated,
    /// Not applicable (non-verification frame or unexecuted).
    NotApplicable,
}

/// Dispatch metadata known inside `execute_frame` with zero extra database reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameDispatchInfo {
    /// How the frame was evaluated.
    pub eval_path: FrameEvalPath,
    /// Provenance of verification for this frame.
    pub verify_source: FrameVerifySource,
    /// Code hash of the already-loaded target account, if available without extra lookup.
    pub target_code_hash: Option<B256>,
    /// Whether the target account had an EIP-7702 delegation indicator.
    pub is_delegated_7702: bool,
    /// Whether the target resolved to a registered precompile.
    pub is_precompile: bool,
}

/// Opt-in boundary observer for EIP-8141 frame transactions.
pub trait FrameTelemetrySink {
    /// Called on entry to EIP-8141 transaction preparation.
    fn on_tx_start(&mut self, _tx: &TxEip8141) {}

    /// Called before static constraint and gas-reservation checks.
    fn on_static_checks_start(&mut self) {}

    /// Called after static constraint and gas-reservation checks.
    fn on_static_checks_end(&mut self) {}

    /// Called before `tx.signature_hash()` computation.
    fn on_sig_hash_start(&mut self) {}

    /// Called after `tx.signature_hash()` computation.
    fn on_sig_hash_end(&mut self) {}

    /// Called before the frame execution loop begins.
    fn on_frames_start(&mut self, _tx: &TxEip8141, _gas: &FrameGas, _prefix_only: bool) {}

    /// Called immediately before executing frame `index`.
    fn on_frame_start(&mut self, _index: usize, _frame: &Frame, _resolved_target: Address) {}

    /// Called once frame dispatch determines evaluation path, cache provenance, and loaded code.
    fn on_frame_dispatch(&mut self, _index: usize, _info: FrameDispatchInfo) {}

    /// Called immediately after frame `index` completes (before post-frame rollback/skip handling).
    #[allow(clippy::too_many_arguments)]
    fn on_frame_end(
        &mut self,
        _index: usize,
        _stop: InstrStop,
        _exec_gas_used: u64,
        _state_gas_used: u64,
        _approve_scope: u8,
        _payer_set: bool,
    ) {
    }

    /// Called after the frame execution loop finishes (with final receipts/rollbacks or error).
    fn on_frames_end(
        &mut self,
        _tx: &TxEip8141,
        _frame_result: Option<&FrameTransactionResult>,
        _error: Option<&HandlerError>,
    ) {
    }

    /// Called before frame transaction fee settlement.
    fn on_settlement_start(&mut self) {}

    /// Called after frame transaction fee settlement.
    fn on_settlement_end(&mut self) {}

    /// Called on exit from EIP-8141 transaction execution or on preparation error.
    fn on_tx_end(
        &mut self,
        _tx: &TxEip8141,
        _tx_gas_used: Option<u64>,
        _state_gas_spent: Option<u64>,
        _error: Option<&HandlerError>,
    ) {
    }
}
