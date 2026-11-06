use crate::{Result, cbor, decode, digest, message, mmr, payment::*};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read, Write},
};
use zip::{ZipArchive, ZipWriter, write::FileOptions};

pub const MAX_RECEIPTS: usize = 128;
pub const MAX_BUNDLE: usize = 16 * 1024 * 1024;
const MAX_WASM: usize = 8 * 1024 * 1024;
const MANIFEST: &str = "manifest.cbor";
const SIGNATURE: &str = "manifest.sig";
const POLICY: &str = "policy.cbor";
const WASM: &str = "wasm/verify.wasm";
const JOURNAL: &str = "journal.cbor";
const PHASES: [(&str, u8); 10] = [
    ("zip_parse", 3),
    ("manifest_load", 4),
    ("manifest_signature", 5),
    ("bundle_id", 4),
    ("file_integrity", 5),
    ("wasm_digest_pinned", 4),
    ("policy_validation", 5),
    ("receipts", 6),
    ("mmr_consistency", 4),
    ("final_verdict", 4),
];

type Entries = BTreeMap<String, Vec<u8>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format_version: u16,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    bundle_id: Option<String>,
    created_at: u64,
    files: BTreeMap<String, FileEntry>,
    hash_algorithm: String,
    signature_algorithm: String,
    policy_version: u16,
    wasm_digest: String,
    #[serde(with = "serde_bytes")]
    issuer_public_key: Vec<u8>,
    receipt_count: u64,
    mmr_root: String,
    mmr_profile: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntry {
    size: u64,
    digest: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    policy_version: u16,
    required_phases: Vec<String>,
    class_thresholds: BTreeMap<String, u64>,
    signature_algorithm: String,
    source_class: String,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            policy_version: 1,
            required_phases: PHASES[..9].iter().map(|(name, _)| (*name).into()).collect(),
            class_thresholds: BTreeMap::from([("simulated".into(), 1)]),
            signature_algorithm: ALGORITHM.into(),
            source_class: "simulated".into(),
        }
    }
}

#[derive(Serialize)]
pub struct Phase {
    pub id: u8,
    pub name: &'static str,
    pub status: &'static str,
    pub steps: u8,
}

#[derive(Serialize, Default)]
pub struct Report {
    pub pass: bool,
    pub error: Option<String>,
    pub phases: Vec<Phase>,
    pub steps_passed: u8,
    pub bundle_id: Option<String>,
    pub issuer_fingerprint: Option<String>,
    pub issuer_pinned: bool,
    pub verifier_matched: bool,
    pub mmr_root: Option<String>,
    pub receipts: Vec<ReceiptPayload>,
    pub proofs: Vec<mmr::Proof>,
}

fn receipt_path(index: usize) -> String {
    format!("receipts/{index}.cbor")
}

fn receipt_index(path: &str) -> Option<usize> {
    let index: usize = path
        .strip_prefix("receipts/")?
        .strip_suffix(".cbor")?
        .parse()
        .ok()?;
    (index < MAX_RECEIPTS && receipt_path(index) == path).then_some(index)
}

fn allowed(path: &str) -> bool {
    matches!(path, MANIFEST | SIGNATURE | POLICY | WASM | JOURNAL) || receipt_index(path).is_some()
}

fn zip_write(entries: &Entries) -> Result<Vec<u8>> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, bytes) in entries {
        zip.start_file(
            path,
            FileOptions::default().compression_method(if path == WASM {
                zip::CompressionMethod::Deflated
            } else {
                zip::CompressionMethod::Stored
            }),
        )
        .map_err(message)?;
        zip.write_all(bytes).map_err(message)?;
    }
    let bytes = zip.finish().map_err(message)?.into_inner();
    if bytes.len() > MAX_BUNDLE {
        return Err("pacote excede o limite".into());
    }
    Ok(bytes)
}

fn zip_open(bytes: &[u8]) -> Result<ZipArchive<Cursor<&[u8]>>> {
    if bytes.len() > MAX_BUNDLE {
        return Err("pacote excede o limite".into());
    }
    ZipArchive::new(Cursor::new(bytes)).map_err(message)
}

fn zip_read(mut archive: ZipArchive<Cursor<&[u8]>>) -> Result<Entries> {
    if archive.len() > MAX_RECEIPTS + 5 {
        return Err("muitas entradas ZIP".into());
    }
    let mut entries = BTreeMap::new();
    let mut total = 0;
    for index in 0..archive.len() {
        let file = archive.by_index(index).map_err(message)?;
        let path = file.name().to_owned();
        let limit = match path.as_str() {
            WASM => MAX_WASM,
            JOURNAL => 1024 * 1024,
            MANIFEST => 64 * 1024,
            _ => 16 * 1024,
        };
        if !allowed(&path) || file.size() > limit as u64 || entries.contains_key(&path) {
            return Err(format!("entrada ZIP inválida: {path}"));
        }
        let mut bytes = Vec::new();
        let size = file.size() as usize;
        file.take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(message)?;
        total += bytes.len();
        if bytes.len() != size || total > MAX_BUNDLE {
            return Err("tamanho descompactado inválido".into());
        }
        entries.insert(path, bytes);
    }
    Ok(entries)
}

pub fn tamper_bundle(bytes: &[u8], path: &str) -> Result<Vec<u8>> {
    let mut entries = zip_read(zip_open(bytes)?)?;
    let target = entries.get_mut(path).ok_or("arquivo ausente")?;
    // Change the manifest signature (or a payload byte) while preserving ZIP checksums.
    let position = target.len() / 2;
    *target.get_mut(position).ok_or("arquivo vazio")? ^= 1;
    zip_write(&entries)
}

fn manifest_id(manifest: &mut Manifest) -> Result<String> {
    let id = manifest.bundle_id.take();
    let result = cbor(manifest).map(|bytes| digest(&bytes));
    manifest.bundle_id = id;
    result
}

fn record(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

pub fn mmr_root(records: &[[u8; 32]]) -> Result<String> {
    let mut mmr = mmr::Frontier::default();
    for record in records {
        mmr.append(record).map_err(|error| format!("{error:?}"))?;
    }
    mmr.root()
        .map(|root| format!("blake3:{}", hex::encode(root)))
        .map_err(|error| format!("{error:?}"))
}

pub fn export_bundle(
    receipts: Vec<Vec<u8>>,
    wasm: Vec<u8>,
    seed: &[u8; 32],
    randomness: &[u8; 32],
    now: u64,
) -> Result<Vec<u8>> {
    if receipts.is_empty() || receipts.len() > MAX_RECEIPTS {
        return Err("quantidade de recibos inválida".into());
    }
    if !valid_wasm(&wasm) {
        return Err("verificador WASM inválido".into());
    }
    let records: Vec<_> = receipts.iter().map(|bytes| record(bytes)).collect();
    let proofs = (0..records.len())
        .map(|index| mmr::prove(&records, index))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| format!("{error:?}"))?;
    let mut entries: Entries = receipts
        .into_iter()
        .enumerate()
        .map(|(index, bytes)| (receipt_path(index), bytes))
        .collect();
    let wasm_digest = digest(&wasm);
    entries.insert(WASM.into(), wasm);
    entries.insert(JOURNAL.into(), cbor(&proofs)?);
    entries.insert(POLICY.into(), cbor(&Policy::default())?);
    let mut manifest = Manifest {
        format_version: 1,
        bundle_id: None,
        created_at: now,
        files: entries
            .iter()
            .map(|(path, bytes)| {
                (
                    path.clone(),
                    FileEntry {
                        size: bytes.len() as u64,
                        digest: digest(bytes),
                    },
                )
            })
            .collect(),
        hash_algorithm: "BLAKE3".into(),
        signature_algorithm: ALGORITHM.into(),
        policy_version: 1,
        wasm_digest,
        issuer_public_key: issuer_key(seed),
        receipt_count: records.len() as u64,
        mmr_root: mmr_root(&records)?,
        mmr_profile: hex::encode(mmr::profile_digest()),
    };
    manifest.bundle_id = Some(manifest_id(&mut manifest)?);
    let encoded = cbor(&manifest)?;
    let signature = sign(seed, randomness, &encoded, MANIFEST_CONTEXT)?;
    entries.insert(MANIFEST.into(), encoded);
    entries.insert(SIGNATURE.into(), signature);
    zip_write(&entries)
}

fn valid_wasm(bytes: &[u8]) -> bool {
    bytes.len() <= MAX_WASM && bytes.len() > 8 && bytes.starts_with(b"\0asm\x01\0\0\0")
}

pub fn verify_bundle(
    bytes: &[u8],
    trusted_wasm: Option<&[u8]>,
    pinned_issuer: Option<&str>,
) -> Report {
    let mut report = Report::default();
    let result = verify(bytes, trusted_wasm, pinned_issuer, &mut report);
    match result {
        Ok(()) => report.pass = true,
        Err(error) => {
            let index = report.phases.len();
            let (name, _) = PHASES[index];
            report.phases.push(Phase {
                id: index as u8 + 1,
                name,
                status: "FAIL",
                steps: 0,
            });
            report.error = Some(error);
        }
    }
    for (index, (name, _)) in PHASES.iter().enumerate().skip(report.phases.len()) {
        report.phases.push(Phase {
            id: index as u8 + 1,
            name,
            status: "SKIP",
            steps: 0,
        });
    }
    report
}

fn verify(
    bytes: &[u8],
    trusted_wasm: Option<&[u8]>,
    pinned_issuer: Option<&str>,
    report: &mut Report,
) -> Result<()> {
    let mut current_steps = 0;
    macro_rules! check {
        ($condition:expr, $error:expr) => {{
            if !$condition {
                return Err($error.into());
            }
            current_steps += 1;
            report.steps_passed += 1;
        }};
    }
    macro_rules! phase {
        () => {{
            let index = report.phases.len();
            let (name, expected_steps) = PHASES[index];
            debug_assert_eq!(current_steps, expected_steps);
            report.phases.push(Phase {
                id: index as u8 + 1,
                name,
                status: "PASS",
                steps: current_steps,
            });
            current_steps = 0;
        }};
    }
    // 1. ZIP
    let archive = zip_open(bytes)?;
    check!(!archive.is_empty(), "ZIP vazio");
    let entries = zip_read(archive)?;
    check!(
        entries.keys().all(|path| allowed(path)),
        "entrada não reconhecida"
    );
    check!(
        entries.keys().any(|path| receipt_index(path).is_some()),
        "ZIP sem recibos"
    );
    phase!();

    // 2. Manifest
    let raw = entries.get(MANIFEST).ok_or("manifest.cbor ausente")?;
    check!(!raw.is_empty(), "manifesto vazio");
    let mut manifest: Manifest = serde_cbor::from_slice(raw).map_err(message)?;
    check!(manifest.created_at > 0, "timestamp do manifesto inválido");
    check!(
        manifest.receipt_count > 0 && manifest.receipt_count <= MAX_RECEIPTS as u64,
        "contagem fora do limite"
    );
    check!(
        manifest.format_version == 1,
        "versão do manifesto incompatível"
    );
    phase!();

    // 3. Signature
    let signature = entries.get(SIGNATURE).ok_or("manifest.sig ausente")?;
    check!(!signature.is_empty(), "assinatura do manifesto vazia");
    check!(
        manifest.signature_algorithm == ALGORITHM,
        "algoritmo incompatível"
    );
    check!(
        signature.len() == fips204::ml_dsa_65::SIG_LEN,
        "tamanho da assinatura inválido"
    );
    let key = public_key(&manifest.issuer_public_key)?;
    check!(
        manifest.issuer_public_key.len() == fips204::ml_dsa_65::PK_LEN,
        "chave do emissor inválida"
    );
    check!(
        verify_signature(&key, raw, signature, MANIFEST_CONTEXT),
        "assinatura do manifesto inválida"
    );
    phase!();

    // 4. Bundle identity
    check!(
        cbor(&manifest)? == *raw,
        "manifesto fora do perfil determinístico"
    );
    check!(
        manifest.hash_algorithm == "BLAKE3",
        "algoritmo de hash inválido"
    );
    let bundle_id = manifest.bundle_id.clone().ok_or("bundle_id ausente")?;
    check!(
        valid_id(&bundle_id, "blake3:", 64),
        "formato de bundle_id inválido"
    );
    check!(
        manifest_id(&mut manifest)? == bundle_id,
        "bundle_id divergente"
    );
    phase!();

    // 5. File inventory (WASM has its own phase).
    let paths: Vec<_> = (0..manifest.receipt_count as usize)
        .map(receipt_path)
        .collect();
    check!(entries.contains_key(POLICY), "policy.cbor ausente");
    check!(entries.contains_key(JOURNAL), "journal.cbor ausente");
    check!(
        entries
            .keys()
            .filter(|path| receipt_index(path).is_some())
            .count()
            == paths.len()
            && paths.iter().all(|path| entries.contains_key(path)),
        "inventário de recibos divergente"
    );
    let ordinary: Vec<_> = paths
        .iter()
        .map(String::as_str)
        .chain([POLICY, JOURNAL])
        .collect();
    check!(
        manifest
            .files
            .keys()
            .filter(|path| path.as_str() != WASM)
            .count()
            == ordinary.len(),
        "inventário do manifesto divergente"
    );
    for path in ordinary {
        let file = manifest
            .files
            .get(path)
            .ok_or_else(|| format!("{path} ausente do manifesto"))?;
        let data = &entries[path];
        if file.size != data.len() as u64 || file.digest != digest(data) {
            return Err(format!("tamanho ou digest divergente em {path}"));
        }
    }
    check!(
        !entries[POLICY].is_empty() && !entries[JOURNAL].is_empty(),
        "política ou journal vazios"
    );
    phase!();

    // 6. WASM pinning
    let wasm = entries.get(WASM).ok_or("WASM ausente")?;
    check!(valid_wasm(wasm), "cabeçalho ou tamanho WASM inválido");
    let file = manifest
        .files
        .get(WASM)
        .ok_or("WASM ausente do manifesto")?;
    check!(file.size == wasm.len() as u64, "tamanho do WASM divergente");
    check!(
        file.digest == manifest.wasm_digest && digest(wasm) == manifest.wasm_digest,
        "digest do WASM divergente"
    );
    check!(
        trusted_wasm.is_none_or(|trusted| trusted == wasm),
        "WASM do pacote diverge do verificador instalado"
    );
    phase!();

    // 7. Policy
    let policy: Policy = decode(&entries[POLICY])?;
    let expected = Policy::default();
    check!(
        policy.policy_version == 1 && manifest.policy_version == 1,
        "versão da política inválida"
    );
    check!(
        policy.required_phases == expected.required_phases,
        "fases exigidas inválidas"
    );
    check!(
        policy.class_thresholds == expected.class_thresholds,
        "limiares inválidos"
    );
    check!(
        policy.signature_algorithm == ALGORITHM,
        "algoritmo de política incompatível"
    );
    check!(
        policy.source_class == expected.source_class,
        "classe da evidência incompatível"
    );
    phase!();

    // 8. Receipts
    let receipts = paths
        .iter()
        .map(|path| decode::<Receipt>(&entries[path]))
        .collect::<Result<Vec<_>>>()?;
    check!(
        receipts.len() as u64 == manifest.receipt_count,
        "contagem de recibos divergente"
    );
    let payloads = receipts
        .iter()
        .map(|receipt| cbor(&receipt.payload))
        .collect::<Result<Vec<_>>>()?;
    check!(
        receipts
            .iter()
            .zip(&payloads)
            .all(|(receipt, payload)| verify_signature(
                &key,
                payload,
                &receipt.signature,
                RECEIPT_CONTEXT
            )),
        "assinatura de recibo inválida"
    );
    check!(
        receipts
            .iter()
            .zip(&payloads)
            .all(|(receipt, payload)| receipt.canonical_payload_digest == digest(payload)),
        "digest de recibo divergente"
    );
    check!(
        receipts.iter().all(|receipt| {
            let p = &receipt.payload;
            (p.payment_method != Method::Pix
                || (p.txid_digest.is_some() && p.end_to_end_id_digest.is_some()))
                && [&p.txid_digest, &p.end_to_end_id_digest]
                    .into_iter()
                    .flatten()
                    .all(|value| valid_id(value, "blake3:", 64))
        }),
        "pseudônimo inválido"
    );
    check!(
        receipts
            .iter()
            .all(|receipt| receipt.payload.reconciliation == Reconciliation::SimulatedLedger),
        "reconciliação inválida"
    );
    let mut event_ids = std::collections::BTreeSet::new();
    let mut receipt_ids = std::collections::BTreeSet::new();
    check!(
        receipts.iter().all(|receipt| {
            let p = &receipt.payload;
            p.provider == "simulator"
                && p.currency == "BRL"
                && (1..=9_000_000_000_000).contains(&p.amount)
                && p.occurred_at > 0
                && p.observed_at > 0
                && valid_id(&p.receipt_id, "rcp_", 32)
                && valid_id(&p.provider_event_id, "evt_", 32)
                && receipt_ids.insert(&p.receipt_id)
                && event_ids.insert(&p.provider_event_id)
                && valid_split(&p.event_type, p.split_percent)
                && p.split_amount
                    == p.split_percent
                        .map(|percent| p.amount * u64::from(percent) / 100)
        }),
        "evento de pagamento inválido"
    );
    phase!();

    // 9. Append-only MMR snapshot and inclusion proofs
    let records: Vec<_> = paths.iter().map(|path| record(&entries[path])).collect();
    let proofs: Vec<mmr::Proof> = decode(&entries[JOURNAL])?;
    check!(
        manifest.mmr_profile == hex::encode(mmr::profile_digest()),
        "perfil MMR divergente"
    );
    check!(
        receipts
            .iter()
            .enumerate()
            .all(|(index, receipt)| receipt.payload.mmr_leaf_index == index as u64),
        "ordem MMR divergente"
    );
    check!(
        mmr_root(&records)? == manifest.mmr_root,
        "raiz MMR divergente"
    );
    let root: [u8; 32] = hex::decode(&manifest.mmr_root[7..])
        .map_err(message)?
        .try_into()
        .map_err(|_| "raiz MMR inválida")?;
    check!(
        proofs.len() == records.len()
            && proofs
                .iter()
                .zip(&records)
                .enumerate()
                .all(|(index, (proof, record))| proof.leaf_index == index as u64
                    && mmr::verify(record, proof, manifest.receipt_count, &root).is_ok()),
        "prova MMR inválida"
    );
    phase!();

    // 10. Verdict
    check!(report.phases.len() == 9, "fluxo de verificação incompleto");
    check!(!receipts.is_empty(), "pacote vazio");
    let fingerprint = digest(&manifest.issuer_public_key);
    report.issuer_fingerprint = Some(fingerprint.clone());
    check!(
        pinned_issuer.is_none_or(|pin| pin == fingerprint),
        "fingerprint do emissor divergente"
    );
    check!(
        manifest.receipt_count >= policy.class_thresholds["simulated"],
        "limiar da política não atingido"
    );
    phase!();
    debug_assert_eq!(current_steps, 0);
    report.bundle_id = Some(bundle_id);
    report.issuer_pinned = pinned_issuer.is_some();
    report.verifier_matched = trusted_wasm.is_some();
    report.mmr_root = Some(manifest.mmr_root);
    report.receipts = receipts
        .into_iter()
        .map(|receipt| receipt.payload)
        .collect();
    report.proofs = proofs;
    Ok(())
}
