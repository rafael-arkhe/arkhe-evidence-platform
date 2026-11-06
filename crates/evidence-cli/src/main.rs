use clap::{Parser, Subcommand};
use evidence_core::{
    Issuance, MAX_BUNDLE, Method, PaymentEvent, PaymentEventSource, SimulatorSource,
};
use rand::random;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

const DEMO_SECRET: &str = "arkhe-track1-loopback-only";

#[derive(Parser)]
#[command(name = "evidence-cli")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Emit {
        #[arg(long)]
        amount: u64,
        #[arg(long, conflicts_with = "card")]
        pix: bool,
        #[arg(long)]
        card: bool,
        #[arg(long, value_parser = parse_split)]
        split: Option<u8>,
        #[arg(long)]
        event_id: Option<String>,
    },
    Export {
        #[arg(long)]
        out: PathBuf,
    },
    Verify {
        bundle: PathBuf,
        #[arg(long)]
        issuer: Option<String>,
        #[arg(long)]
        verifier: Option<PathBuf>,
    },
    Tamper {
        bundle: PathBuf,
        #[arg(long, default_value = "receipts/0.cbor")]
        entry: String,
        #[arg(long)]
        out: PathBuf,
    },
    #[command(hide = true)]
    Bridge,
}

fn parse_split(value: &str) -> Result<u8, String> {
    value
        .strip_prefix("percent:")
        .and_then(|value| value.parse().ok())
        .filter(|value| (1..=99).contains(value))
        .ok_or("use percent:1 até percent:99".into())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs()
}

fn secret() -> String {
    std::env::var("SIMULATOR_SECRET").unwrap_or_else(|_| DEMO_SECRET.into())
}

fn api(path: &str) -> String {
    format!(
        "{}{}",
        std::env::var("ARKHE_API_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:3000".into())
            .trim_end_matches('/'),
        path
    )
}

fn request(
    response: Result<ureq::Response, ureq::Error>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    let (response, failed) = match response {
        Ok(response) => (response, false),
        Err(ureq::Error::Status(_, response)) => (response, true),
        Err(error) => return Err(error.into()),
    };
    let status = response.status();
    response
        .into_reader()
        .take(MAX_BUNDLE as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BUNDLE {
        return Err("resposta excede o limite".into());
    }
    if failed {
        return Err(format!("HTTP {status} {}", String::from_utf8_lossy(&bytes)).into());
    }
    Ok(bytes)
}

fn read(path: &PathBuf) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_BUNDLE as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BUNDLE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "arquivo excede o limite",
        ));
    }
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum Bridge {
    Ingest {
        raw: String,
        signature: String,
        secret: String,
        seed: String,
        pseudonym_secret: String,
        records: Vec<String>,
    },
    Export {
        receipts: Vec<String>,
        seed: String,
        wasm_path: PathBuf,
    },
    Issuer {
        seed: String,
    },
}

fn key(value: &str) -> Result<[u8; 32], String> {
    hex::decode(value)
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|_| "chave inválida".into())
}

fn bridge(input: Bridge) -> Result<Option<Value>, String> {
    match input {
        Bridge::Ingest {
            raw,
            signature,
            secret,
            seed,
            pseudonym_secret,
            records,
        } => {
            let raw = hex::decode(raw).map_err(|_| "invalid_event")?;
            let simulator = SimulatorSource(secret.as_bytes());
            simulator.verify_authenticity(
                &raw,
                &HashMap::from([("x-simulator-signature".into(), signature)]),
            )?;
            let event = simulator.extract_event(&raw)?;
            let event_id = event.event_id.clone();
            let receipt_id = format!("rcp_{:032x}", random::<u128>());
            let index = records.len();
            // At capacity, authenticate and extract the event so a retry can still deduplicate.
            if index >= evidence_core::MAX_RECEIPTS {
                return Ok(Some(json!({"eventId": event_id, "capacity": true})));
            }
            let receipt = evidence_core::issue(
                &simulator,
                event,
                Issuance {
                    receipt_id: receipt_id.clone(),
                    index: index as u64,
                    now: now(),
                    issuer_seed: &key(&seed)?,
                    pseudonym_secret: &key(&pseudonym_secret)?,
                    randomness: &random(),
                },
            )?;
            let record = evidence_core::digest(&receipt);
            let mut records = records
                .iter()
                .map(|value| key(value))
                .collect::<Result<Vec<_>, _>>()?;
            records.push(key(&record[7..])?);
            Ok(Some(json!({
                "eventId": event_id, "receiptId": receipt_id, "mmrLeafIndex": index,
                "receipt": hex::encode(receipt), "record": &record[7..], "mmrRoot": evidence_core::mmr_root(&records)?
            })))
        }
        Bridge::Export {
            receipts,
            seed,
            wasm_path,
        } => {
            let receipts = receipts
                .iter()
                .map(hex::decode)
                .collect::<Result<_, _>>()
                .map_err(|error| error.to_string())?;
            let wasm = read(&wasm_path).map_err(|error| error.to_string())?;
            let bundle =
                evidence_core::export_bundle(receipts, wasm, &key(&seed)?, &random(), now())?;
            std::io::stdout()
                .write_all(&bundle)
                .map_err(|error| error.to_string())?;
            Ok(None)
        }
        Bridge::Issuer { seed } => Ok(Some(json!({
            "issuerFingerprint": evidence_core::digest(&evidence_core::issuer_key(&key(&seed)?))
        }))),
    }
}

fn run() -> Result<bool, Box<dyn std::error::Error>> {
    match Args::parse().command {
        Command::Emit {
            amount,
            pix: _,
            card,
            split,
            event_id,
        } => {
            let payload = PaymentEvent {
                event_id: event_id.unwrap_or_else(|| format!("evt_{:032x}", random::<u128>())),
                event_type: if split.is_some() {
                    evidence_core::EventType::SplitExecuted
                } else {
                    evidence_core::EventType::PaymentSettled
                },
                occurred_at: now(),
                amount,
                currency: "BRL".into(),
                payment_method: if card { Method::Card } else { Method::Pix },
                status: "SETTLED".into(),
                end_to_end_id: (!card).then(|| format!("E{:032x}", random::<u128>())),
                txid: (!card).then(|| format!("{:032x}", random::<u128>())),
                split_percent: split,
            };
            let bytes = serde_json::to_vec(&payload)?;
            let signature = SimulatorSource(secret().as_bytes()).signature(&bytes);
            let response = request(
                ureq::post(&api("/webhook"))
                    .timeout(std::time::Duration::from_secs(30))
                    .set("Content-Type", "application/json")
                    .set("X-Provider-Id", "simulator")
                    .set("X-Simulator-Signature", &signature)
                    .send_bytes(&bytes),
            )?;
            println!("{}", String::from_utf8(response)?);
        }
        Command::Export { out } => {
            let bytes = request(
                ureq::post(&api("/export"))
                    .timeout(std::time::Duration::from_secs(30))
                    .call(),
            )?;
            fs::write(&out, &bytes)?;
            println!("{} ({} bytes)", out.display(), bytes.len());
        }
        Command::Verify {
            bundle,
            issuer,
            verifier,
        } => {
            let trusted = verifier.as_ref().map(read).transpose()?;
            let report = evidence_core::verify_bundle(
                &read(&bundle)?,
                trusted.as_deref(),
                issuer.as_deref(),
            );
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(report.pass);
        }
        Command::Tamper { bundle, entry, out } => {
            let bytes = evidence_core::tamper_bundle(&read(&bundle)?, &entry)?;
            fs::write(out, bytes)?;
        }
        Command::Bridge => {
            let result = bridge(serde_json::from_reader(std::io::stdin().lock())?)?;
            if let Some(result) = result {
                println!("{result}");
            }
        }
    }
    Ok(true)
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}
