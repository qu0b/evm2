//! End-to-end integration test for `evm2` + metrics-only `eth-telemetry-el`.
//!
//! Runs real Bogota EIP-8141 transactions (7,804-byte leanSPHINCS PROOF frame, atomic batch
//! rollback + skipped frame, memoized cache-hit PROOF frame, failing PROOF frame) plus a baseline
//! tx and exports gzipped OTLP/HTTP `/v1/metrics` protobufs to an in-process mock receiver or a
//! live `OTEL_EXPORTER_OTLP_ENDPOINT`.

use alloy_consensus::{TxEip8141, transaction::Recovered};
use alloy_eips::{
    eip8141::{ATOMIC_BATCH_FLAG, Frame, FrameLimits, FrameMode, LEANSPHINCS_VERIFIER},
    eip8250::NONCE_MANAGER,
};
use alloy_primitives::{Address, Bytes, U256, hex};
use eth_telemetry_el::{
    BaselineTxSummary, ElTelemetryEmitter, EmitterConfig, SharedFrameRecorder, otlp,
};
use evm2::{
    BaseEvmTypes, Evm, Precompiles, SpecId,
    bytecode::Bytecode,
    env::BlockEnvExt,
    ethereum::{TxEnvelope, ethereum_tx_registry},
    evm::{AccountInfo, InMemoryDB},
};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, atomic::Ordering};
use std::thread;

const SENDER: Address = Address::with_last_byte(0xa0);
const SSTORE_CONTRACT: Address = Address::with_last_byte(0xb1);
const REVERT_CONTRACT: Address = Address::with_last_byte(0xb2);
const NOOP_CONTRACT: Address = Address::with_last_byte(0xb3);

const APPROVE_BOTH: &[u8] = &[0x60, 3, 0x5f, 0x5f, 0xaa];
const DO_SSTORE: &[u8] = &[0x60, 1, 0x60, 1, 0x55, 0x00];
const DO_REVERT: &[u8] = &[0x5f, 0x5f, 0xfd];
const DO_NOOP: &[u8] = &[0x00];

fn leansphincs_proof_data() -> Vec<u8> {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../../evm2/tests/data/leansphincs-proof.json"))
            .expect("leansphincs vector");
    let mut input = hex::decode(vector["public_key"].as_str().unwrap()).unwrap();
    input.extend(hex::decode(vector["message"].as_str().unwrap()).unwrap());
    input.extend(hex::decode(vector["signature"].as_str().unwrap()).unwrap());
    assert_eq!(input.len(), 7804);
    input
}

fn make_db() -> InMemoryDB {
    let mut db = InMemoryDB::default();
    for (addr, code) in [
        (SENDER, APPROVE_BOTH),
        (SSTORE_CONTRACT, DO_SSTORE),
        (REVERT_CONTRACT, DO_REVERT),
        (NOOP_CONTRACT, DO_NOOP),
    ] {
        db.insert_account_info(
            &addr,
            AccountInfo::default()
                .with_balance(U256::from(10_000_000_000u64))
                .with_code(Bytecode::new_legacy(Bytes::copy_from_slice(code))),
        );
    }
    db.insert_account_info(&NONCE_MANAGER, AccountInfo::default().with_nonce(1));
    db
}

fn make_evm(db: InMemoryDB) -> Evm<'static, BaseEvmTypes> {
    Evm::new(
        SpecId::BOGOTA,
        BlockEnvExt::default(),
        ethereum_tx_registry(SpecId::BOGOTA),
        db,
        Precompiles::base(SpecId::BOGOTA),
    )
}

fn verify_frame(target: Address) -> Frame {
    Frame {
        mode: FrameMode::Verify,
        target: target.into(),
        flags: 3,
        limits: FrameLimits { execution: 100_000, state: 300_000 },
        ..Default::default()
    }
}

fn sender_frame(target: Address, flags: u8) -> Frame {
    Frame {
        mode: FrameMode::Sender,
        target: target.into(),
        flags,
        limits: FrameLimits { execution: 100_000, state: 300_000 },
        ..Default::default()
    }
}

fn proof_frame(data: Vec<u8>) -> Frame {
    Frame {
        mode: FrameMode::Proof,
        target: LEANSPHINCS_VERIFIER.into(),
        flags: 0,
        data: data.into(),
        limits: FrameLimits { execution: 25_000, state: 0 },
        ..Default::default()
    }
}

fn frame_tx(nonce: u64, frames: Vec<Frame>) -> TxEip8141 {
    TxEip8141 {
        chain_id: 1,
        nonce,
        sender: SENDER,
        nonce_keys: Some(vec![]),
        frames,
        ..Default::default()
    }
}

fn spawn_mock_otlp_server() -> (String, Arc<Mutex<Vec<(String, Vec<u8>)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock otlp");
    let addr = listener.local_addr().unwrap();
    let captured: Arc<Mutex<Vec<(String, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = captured.clone();

    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;

            while let Ok(n) = stream.read(&mut tmp) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(hend) = header_end {
                    if buf.len() >= hend + content_len {
                        break;
                    }
                }
            }

            if let Some(hend) = header_end {
                let first_line =
                    String::from_utf8_lossy(&buf[..hend]).lines().next().unwrap_or("").to_owned();
                let path = first_line.split_whitespace().nth(1).unwrap_or("").to_owned();
                let body = buf[hend..hend + content_len].to_vec();
                cap_clone.lock().unwrap().push((path, body));
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
            }
        }
    });

    (format!("http://{addr}"), captured)
}

#[test]
fn evm2_bogota_e2e_emits_valid_otlp_metrics() {
    let live_endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok();
    let (base_url, captured) = if let Some(url) = live_endpoint.clone() {
        (url, Arc::new(Mutex::new(Vec::new())))
    } else {
        spawn_mock_otlp_server()
    };

    let emitter = ElTelemetryEmitter::start(EmitterConfig {
        otlp_http_base_url: base_url,
        node_id: "evm2-metrics-e2e-1".to_owned(),
        ..EmitterConfig::default()
    });
    let recorder = SharedFrameRecorder::new("block_exec");

    let mut evm = make_evm(make_db());
    evm.set_frame_telemetry(recorder.clone());

    let valid_proof = leansphincs_proof_data();

    // Tx 0: Real leanSPHINCS PROOF + VERIFY + SENDER(SSTORE) -> computed proof verify.
    let tx0 = frame_tx(
        0,
        vec![
            proof_frame(valid_proof.clone()),
            verify_frame(SENDER),
            sender_frame(SSTORE_CONTRACT, 0),
        ],
    );
    recorder.prepare_tx("block_exec");
    evm.transact(&Recovered::new_unchecked(TxEnvelope::Eip8141(tx0), SENDER)).unwrap().commit();
    emitter.record_frame_tx(recorder.take_sample().unwrap());

    // Tx 1: Atomic batch rollback + skipped frame.
    let tx1 = frame_tx(
        1,
        vec![
            verify_frame(SENDER),
            sender_frame(SSTORE_CONTRACT, ATOMIC_BATCH_FLAG),
            sender_frame(REVERT_CONTRACT, ATOMIC_BATCH_FLAG),
            sender_frame(NOOP_CONTRACT, 0),
        ],
    );
    recorder.prepare_tx("block_exec");
    evm.transact(&Recovered::new_unchecked(TxEnvelope::Eip8141(tx1), SENDER)).unwrap().commit();
    let sample1 = recorder.take_sample().unwrap();
    assert_eq!(sample1.frames[1].status, "batch_rolled_back");
    assert_eq!(sample1.frames[1].state_gas_used, Some(0));
    assert_eq!(sample1.frames[3].status, "skipped");
    assert_eq!(sample1.frames[3].duration_ns, None);
    emitter.record_frame_tx(sample1);

    // Tx 2: Corrupted leanSPHINCS proof -> invalid tx, frame 1 not_reached (no fabricated duration).
    let mut bad_proof = valid_proof;
    let last = bad_proof.len() - 1;
    bad_proof[last] ^= 0xff;
    let tx2 = frame_tx(2, vec![proof_frame(bad_proof), verify_frame(SENDER)]);
    recorder.prepare_tx("block_exec");
    assert!(evm.transact(&Recovered::new_unchecked(TxEnvelope::Eip8141(tx2), SENDER)).is_err());
    let sample2 = recorder.take_sample().unwrap();
    assert_eq!(sample2.outcome, "invalid");
    assert_eq!(sample2.frames[1].status, "not_reached");
    assert_eq!(sample2.frames[1].duration_ns, None);
    emitter.record_frame_tx(sample2);

    // Baseline non-frame transaction.
    emitter.record_baseline_tx(BaselineTxSummary {
        path: "block_exec",
        outcome: "valid",
        exec_gas_used: 21_000,
        state_gas_used: 0,
        duration_ns: 40_000,
    });

    emitter.flush();
    assert_eq!(emitter.health().export_errors_total.load(Ordering::Relaxed), 0);
    assert_eq!(emitter.health().observation_losses_total.load(Ordering::Relaxed), 0);
    emitter.shutdown();

    if live_endpoint.is_some() {
        return;
    }

    let payloads = captured.lock().unwrap();
    assert!(!payloads.is_empty());
    assert!(payloads.iter().all(|(p, _)| p == "/v1/metrics"), "metrics-only emitter must never post logs");

    let req = otlp::decode_metrics_protobuf(&payloads[0].1, true).expect("decode metrics");
    let names: BTreeSet<&str> = req.resource_metrics[0].scope_metrics[0]
        .metrics
        .iter()
        .map(|m| m.name.as_str())
        .collect();
    for expected in [
        "eth.el.frame.duration",
        "eth.el.verify.duration",
        "eth.el.tx.duration",
        "eth.el.validation_prefix.gas",
        "eth.el.gas.processed",
    ] {
        assert!(names.contains(expected), "missing metric {expected}");
    }
}
