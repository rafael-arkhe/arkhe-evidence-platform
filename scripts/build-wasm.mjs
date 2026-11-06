import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdirSync } from 'node:fs';

const root = fileURLToPath(new URL('../', import.meta.url));
const output = fileURLToPath(new URL('../apps/verifier-web/src/wasm/', import.meta.url));
mkdirSync(output, { recursive: true });
execFileSync('cargo', ['build', '--locked', '--release', '-p', 'evidence-wasm', '--target', 'wasm32-unknown-unknown'], { cwd: root, stdio: 'inherit' });
execFileSync('wasm-bindgen', ['--target', 'web', '--no-typescript', '--out-dir', output,
  'target/wasm32-unknown-unknown/release/evidence_wasm.wasm'], { cwd: root, stdio: 'inherit' });
