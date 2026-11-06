use evidence_core::*;
use serde_json::json;
use std::collections::HashMap;

const SEED: [u8; 32] = [7; 32];
const SECRET: [u8; 32] = [8; 32];
const RANDOM: [u8; 32] = [9; 32];
const WASM: &[u8] = b"\0asm\x01\0\0\0\0\x01\0";

fn event(index: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "event_id": format!("evt_{index:032x}"), "event_type": "PAYMENT_SETTLED",
        "occurred_at": 1, "amount": 1000, "currency": "BRL", "payment_method": "PIX",
        "status": "SETTLED", "end_to_end_id": "E-private-123", "txid": "private-456"
    }))
    .unwrap()
}

fn receipt(index: u64) -> Vec<u8> {
    let simulator = SimulatorSource(b"test");
    let source: &dyn PaymentEventSource = &simulator;
    issue(
        source,
        source.extract_event(&event(index)).unwrap(),
        Issuance {
            receipt_id: format!("rcp_{index:032x}"),
            index,
            now: 2,
            issuer_seed: &SEED,
            pseudonym_secret: &SECRET,
            randomness: &RANDOM,
        },
    )
    .unwrap()
}

fn bundle(count: u64) -> Vec<u8> {
    export_bundle(
        (0..count).map(receipt).collect(),
        WASM.to_vec(),
        &SEED,
        &RANDOM,
        3,
    )
    .unwrap()
}

#[test]
fn simulator_authenticates_raw_bytes() {
    let simulator = SimulatorSource(b"test");
    let raw = event(0);
    let headers = HashMap::from([("x-simulator-signature".into(), simulator.signature(&raw))]);
    assert!(simulator.verify_authenticity(&raw, &headers).is_ok());
    assert!(simulator.verify_authenticity(&event(1), &headers).is_err());
    assert_eq!(
        simulator
            .reconcile(&simulator.extract_event(&raw).unwrap())
            .unwrap(),
        Reconciliation::SimulatedLedger
    );
    assert!(simulator.extract_event(b"{}").is_err());
}

#[test]
fn deterministic_receipt_excludes_raw_identifiers() {
    let bytes = receipt(0);
    assert_eq!(bytes, receipt(0));
    for value in [b"E-private-123".as_slice(), b"private-456".as_slice()] {
        assert!(!bytes.windows(value.len()).any(|window| window == value));
    }
}

#[test]
fn pseudonym_is_scoped_to_receipt_and_field() {
    let hash = pseudonymize("value", "one", "txid", &SECRET);
    assert_eq!(hash.len(), 71);
    assert_eq!(hash, pseudonymize("value", "one", "txid", &SECRET));
    assert_ne!(hash, pseudonymize("value", "two", "txid", &SECRET));
    assert_ne!(hash, pseudonymize("value", "one", "other", &SECRET));
    assert_ne!(hash, pseudonymize("different", "one", "txid", &SECRET));
}

#[test]
fn verifies_all_44_steps_with_multiple_mmr_peaks() {
    let pin = digest(&issuer_key(&SEED));
    let report = verify_bundle(&bundle(11), Some(WASM), Some(&pin));
    assert!(report.pass, "{:?}", report.error);
    assert_eq!(report.steps_passed, 44);
    assert!(report.issuer_pinned && report.verifier_matched);
    assert_eq!(report.receipts.len(), 11);
    assert_eq!(report.proofs.len(), 11);
    assert!(report.proofs.iter().all(|proof| proof.leaf_count == 11));
    assert_eq!(report.receipts[10].mmr_leaf_index, 10);
}

#[test]
fn tamper_is_attributed_to_the_correct_phase() {
    let bytes = bundle(3);
    for (entry, phase) in [
        ("receipts/0.cbor", 5),
        ("manifest.sig", 3),
        ("wasm/verify.wasm", 6),
    ] {
        let report = verify_bundle(&tamper_bundle(&bytes, entry).unwrap(), Some(WASM), None);
        assert!(!report.pass);
        assert_eq!(
            report
                .phases
                .iter()
                .find(|phase| phase.status == "FAIL")
                .unwrap()
                .id,
            phase
        );
    }
}

#[test]
fn rejects_wrong_trust_inputs_and_corrupt_zip() {
    let bytes = bundle(1);
    for (wasm, pin, expected) in [
        (Some(WASM), Some("wrong-key"), 10),
        (Some(b"different wasm".as_slice()), None, 6),
    ] {
        let report = verify_bundle(&bytes, wasm, pin);
        assert_eq!(
            report
                .phases
                .iter()
                .find(|phase| phase.status == "FAIL")
                .unwrap()
                .id,
            expected
        );
    }
    assert_eq!(
        verify_bundle(b"not zip", None, None).phases[0].status,
        "FAIL"
    );
    assert!(export_bundle(vec![], WASM.to_vec(), &SEED, &RANDOM, 1).is_err());
}

#[test]
fn snapshots_commit_to_order_and_content() {
    let first = verify_bundle(&bundle(1), None, None);
    let second = verify_bundle(&bundle(3), None, None);
    assert!(first.pass && second.pass);
    assert_ne!(first.bundle_id, second.bundle_id);
    assert_ne!(first.mmr_root, second.mmr_root);
    let reordered = export_bundle(
        vec![receipt(1), receipt(0)],
        WASM.to_vec(),
        &SEED,
        &RANDOM,
        3,
    )
    .unwrap();
    assert_eq!(
        verify_bundle(&reordered, None, None).phases[8].status,
        "FAIL"
    );
}

#[test]
fn changed_manifest_payload_fails_signature_verification() {
    let bytes = bundle(3);
    let tampered = tamper_bundle(&bytes, "manifest.cbor").unwrap();
    let report = verify_bundle(&tampered, None, None);
    assert_eq!(report.phases[2].status, "FAIL", "{:?}", report.error);
}

#[test]
fn zip_rejects_duplicate_and_unexpected_entries() {
    use std::io::{Cursor, Write};
    use zip::{ZipArchive, ZipWriter, write::FileOptions};

    let original = bundle(1);
    for bad_name in ["receipts/0.cbor", "../escape", "receipts/00.cbor"] {
        let mut archive = ZipArchive::new(Cursor::new(&original)).unwrap();
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).unwrap();
            zip.start_file(entry.name(), FileOptions::default())
                .unwrap();
            std::io::copy(&mut entry, &mut zip).unwrap();
        }
        zip.start_file(bad_name, FileOptions::default()).unwrap();
        zip.write_all(b"bad entry").unwrap();
        let bytes = zip.finish().unwrap().into_inner();
        let report = verify_bundle(&bytes, None, None);
        assert_eq!(report.phases[0].status, "FAIL", "{bad_name}");
    }
}

#[test]
fn key_pinning_changes_trust_status_without_changing_the_evidence() {
    let bytes = bundle(1);
    let unpinned = verify_bundle(&bytes, None, None);
    let pin = digest(&issuer_key(&SEED));
    let pinned = verify_bundle(&bytes, None, Some(&pin));
    assert!(unpinned.pass && pinned.pass);
    assert!(!unpinned.issuer_pinned && pinned.issuer_pinned);
    assert_eq!(unpinned.bundle_id, pinned.bundle_id);
    assert_eq!(unpinned.mmr_root, pinned.mmr_root);
}

#[test]
fn authenticates_split_amount_and_pseudonyms() {
    let simulator = SimulatorSource(b"test");
    let mut event = simulator.extract_event(&event(0)).unwrap();
    event.event_type = EventType::SplitExecuted;
    event.amount = 50_000;
    event.split_percent = Some(10);
    let encoded = issue(
        &simulator,
        event,
        Issuance {
            receipt_id: format!("rcp_{:032x}", 1),
            index: 0,
            now: 2,
            issuer_seed: &SEED,
            pseudonym_secret: &SECRET,
            randomness: &RANDOM,
        },
    )
    .unwrap();
    let bytes = export_bundle(vec![encoded], WASM.to_vec(), &SEED, &RANDOM, 3).unwrap();
    let report = verify_bundle(&bytes, None, None);
    assert!(report.pass);
    assert_eq!(report.receipts[0].split_amount, Some(5_000));
    assert_ne!(
        report.receipts[0].txid_digest,
        report.receipts[0].end_to_end_id_digest
    );
}
