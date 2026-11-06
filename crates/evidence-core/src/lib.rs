mod bundle;
mod mmr;
mod payment;

pub use bundle::*;
pub use payment::*;

use serde::{Serialize, de::DeserializeOwned};

type Result<T> = std::result::Result<T, String>;

#[derive(Debug)]
enum Error {
    Mmr,
    ResourceLimit,
}

fn cbor(value: &impl Serialize) -> Result<Vec<u8>> {
    let value = serde_cbor::value::to_value(value).map_err(message)?;
    serde_cbor::to_vec(&value).map_err(message)
}

fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let value = serde_cbor::from_slice(bytes).map_err(message)?;
    if cbor(&value)? != bytes {
        return Err("CBOR fora do perfil determinístico".into());
    }
    Ok(value)
}

fn message(error: impl std::fmt::Display) -> String {
    error.to_string()
}

pub fn digest(bytes: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(bytes))
}
