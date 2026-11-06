use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn verify_bundle(bytes: &[u8], pinned_issuer: &str) -> Result<String, JsValue> {
    let report = evidence_core::verify_bundle(
        bytes,
        None,
        (!pinned_issuer.is_empty()).then_some(pinned_issuer),
    );
    serde_json::to_string(&report).map_err(|error| JsValue::from_str(&error.to_string()))
}

#[wasm_bindgen]
pub fn tamper_bundle(bytes: &[u8], path: &str) -> Result<Vec<u8>, JsValue> {
    evidence_core::tamper_bundle(bytes, path).map_err(|error| JsValue::from_str(&error))
}
