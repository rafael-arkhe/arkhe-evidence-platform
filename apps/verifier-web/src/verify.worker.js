import init, { verify_bundle, tamper_bundle } from './wasm/evidence_wasm.js';
import wasmUrl from './wasm/evidence_wasm_bg.wasm?url';

let verifier;

async function loadVerifier() {
  const response = await fetch(wasmUrl);
  if (!response.ok) throw new Error('Falha ao carregar o verificador WASM local.');
  const bytes = new Uint8Array(await response.arrayBuffer());
  await init({ module_or_path: bytes });
}

self.onmessage = async ({ data: { file, issuer, tamper } }) => {
  try {
    verifier ??= loadVerifier().catch(error => { verifier = undefined; throw error; });
    await verifier;
    const start = performance.now();
    const original = new Uint8Array(await file.arrayBuffer());
    const bytes = tamper ? tamper_bundle(original, 'receipts/0.cbor') : original;
    const report = JSON.parse(verify_bundle(bytes, issuer));
    self.postMessage({ report, elapsed: Math.round(performance.now() - start) });
  } catch (error) {
    self.postMessage({ error: String(error) });
  }
};
