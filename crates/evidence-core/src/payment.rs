use crate::{Result, cbor, digest, message};
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;

pub const RECEIPT_CONTEXT: &[u8] = b"arkhe-track1/receipt/v1";
pub const MANIFEST_CONTEXT: &[u8] = b"arkhe-track1/manifest/v1";
pub const ALGORITHM: &str = "ML-DSA-65";

pub trait PaymentEventSource: Send + Sync {
    fn provider_id(&self) -> &'static str;
    fn provider_jurisdiction(&self) -> &'static str;
    fn kyc_tier(&self) -> KycTier;
    fn verify_authenticity(&self, raw: &[u8], headers: &HashMap<String, String>) -> Result<()>;
    fn extract_event(&self, raw: &[u8]) -> Result<PaymentEvent>;
    fn reconcile(&self, event: &PaymentEvent) -> Result<Reconciliation>;
}

pub enum KycTier {
    Simulated,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventType {
    PaymentSettled,
    SplitExecuted,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Method {
    Pix,
    Card,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Reconciliation {
    SimulatedLedger,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentEvent {
    pub event_id: String,
    pub event_type: EventType,
    pub occurred_at: u64,
    pub amount: u64,
    pub currency: String,
    pub payment_method: Method,
    pub status: String,
    pub end_to_end_id: Option<String>,
    pub txid: Option<String>,
    pub split_percent: Option<u8>,
}

pub struct SimulatorSource<'a>(pub &'a [u8]);

impl SimulatorSource<'_> {
    fn mac(&self, raw: &[u8]) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.0).expect("HMAC supports any key length");
        mac.update(raw);
        mac
    }

    pub fn signature(&self, raw: &[u8]) -> String {
        hex::encode(self.mac(raw).finalize().into_bytes())
    }
}

impl PaymentEventSource for SimulatorSource<'_> {
    fn provider_id(&self) -> &'static str {
        "simulator"
    }
    fn provider_jurisdiction(&self) -> &'static str {
        "BR"
    }
    fn kyc_tier(&self) -> KycTier {
        KycTier::Simulated
    }

    fn verify_authenticity(&self, raw: &[u8], headers: &HashMap<String, String>) -> Result<()> {
        let signature = headers
            .get("x-simulator-signature")
            .and_then(|value| hex::decode(value).ok())
            .ok_or("invalid_signature")?;
        self.mac(raw)
            .verify_slice(&signature)
            .map_err(|_| "invalid_signature".into())
    }

    fn extract_event(&self, raw: &[u8]) -> Result<PaymentEvent> {
        let event: PaymentEvent = serde_json::from_slice(raw).map_err(|_| "invalid_event")?;
        if !valid_id(&event.event_id, "evt_", 32)
            || !(1..=9_000_000_000_000).contains(&event.amount)
            || event.currency != "BRL"
            || event.status != "SETTLED"
            || event.occurred_at == 0
            || !valid_split(&event.event_type, event.split_percent)
            || (event.payment_method == Method::Pix
                && (event.end_to_end_id.is_none() || event.txid.is_none()))
            || [&event.end_to_end_id, &event.txid]
                .iter()
                .filter_map(|field| field.as_ref())
                .any(|value| value.is_empty() || value.len() > 128)
        {
            return Err("invalid_event".into());
        }
        Ok(event)
    }

    fn reconcile(&self, _: &PaymentEvent) -> Result<Reconciliation> {
        Ok(Reconciliation::SimulatedLedger)
    }
}

pub(crate) fn valid_split(event_type: &EventType, split: Option<u8>) -> bool {
    matches!(
        (event_type, split),
        (EventType::PaymentSettled, None) | (EventType::SplitExecuted, Some(1..=99))
    )
}

pub(crate) fn valid_id(value: &str, prefix: &str, hex_len: usize) -> bool {
    value.strip_prefix(prefix).is_some_and(|value| {
        value.len() == hex_len
            && value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

pub fn pseudonymize(value: &str, receipt_id: &str, field: &str, secret: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new_keyed(secret);
    hasher.update(b"arkhe-track1/pseudonym/v1\0");
    hasher.update(receipt_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(field.as_bytes());
    hasher.update(b"\0");
    hasher.update(value.as_bytes());
    format!("blake3:{}", hasher.finalize())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptPayload {
    pub receipt_id: String,
    pub provider: String,
    pub provider_event_id: String,
    pub event_type: EventType,
    pub occurred_at: u64,
    pub observed_at: u64,
    pub amount: u64,
    pub currency: String,
    pub payment_method: Method,
    pub end_to_end_id_digest: Option<String>,
    pub txid_digest: Option<String>,
    pub split_percent: Option<u8>,
    pub split_amount: Option<u64>,
    pub reconciliation: Reconciliation,
    pub mmr_leaf_index: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub payload: ReceiptPayload,
    pub canonical_payload_digest: String,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

pub fn issuer_key(seed: &[u8; 32]) -> Vec<u8> {
    ml_dsa_65::KG::keygen_from_seed(seed)
        .0
        .into_bytes()
        .to_vec()
}

pub(crate) fn sign(
    seed: &[u8; 32],
    randomness: &[u8; 32],
    bytes: &[u8],
    context: &[u8],
) -> Result<Vec<u8>> {
    let (_, key) = ml_dsa_65::KG::keygen_from_seed(seed);
    key.try_sign_with_seed(randomness, bytes, context)
        .map(|signature| signature.to_vec())
        .map_err(message)
}

pub(crate) fn public_key(bytes: &[u8]) -> Result<ml_dsa_65::PublicKey> {
    ml_dsa_65::PublicKey::try_from_bytes(bytes.try_into().map_err(|_| "chave ML-DSA-65 inválida")?)
        .map_err(message)
}

pub(crate) fn verify_signature(
    key: &ml_dsa_65::PublicKey,
    bytes: &[u8],
    signature: &[u8],
    context: &[u8],
) -> bool {
    signature
        .try_into()
        .is_ok_and(|signature| key.verify(bytes, signature, context))
}

pub struct Issuance<'a> {
    pub receipt_id: String,
    pub index: u64,
    pub now: u64,
    pub issuer_seed: &'a [u8; 32],
    pub pseudonym_secret: &'a [u8; 32],
    pub randomness: &'a [u8; 32],
}

pub fn issue(
    source: &dyn PaymentEventSource,
    event: PaymentEvent,
    issuance: Issuance<'_>,
) -> Result<Vec<u8>> {
    let reconciliation = source.reconcile(&event)?;
    let pseudonym = |value: Option<String>, field| {
        value.map(|value| {
            pseudonymize(
                &value,
                &issuance.receipt_id,
                field,
                issuance.pseudonym_secret,
            )
        })
    };
    let end_to_end_id_digest = pseudonym(event.end_to_end_id, "end_to_end_id");
    let txid_digest = pseudonym(event.txid, "txid");
    let payload = ReceiptPayload {
        receipt_id: issuance.receipt_id,
        provider: source.provider_id().into(),
        provider_event_id: event.event_id,
        event_type: event.event_type,
        occurred_at: event.occurred_at,
        observed_at: issuance.now,
        amount: event.amount,
        currency: event.currency,
        payment_method: event.payment_method,
        end_to_end_id_digest,
        txid_digest,
        split_percent: event.split_percent,
        split_amount: event
            .split_percent
            .map(|percent| event.amount * u64::from(percent) / 100),
        reconciliation,
        mmr_leaf_index: issuance.index,
    };
    let bytes = cbor(&payload)?;
    cbor(&Receipt {
        payload,
        canonical_payload_digest: digest(&bytes),
        signature: sign(
            issuance.issuer_seed,
            issuance.randomness,
            &bytes,
            RECEIPT_CONTEXT,
        )?,
    })
}
