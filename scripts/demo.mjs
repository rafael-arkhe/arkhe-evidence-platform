import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp } from '../apps/ingestion-api/server.mjs';

const binary = join('target', 'release', process.platform === 'win32' ? 'evidence-cli.exe' : 'evidence-cli');
const state = await mkdtemp(join(tmpdir(), 'arkhe-demo-'));
let server;
let close;
try {
  const service = createApp({ database: join(state, 'demo.sqlite') });
  close = service.close;
  server = service.app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const url = `http://127.0.0.1:${server.address().port}`;
  const env = { ...process.env, ARKHE_API_URL: url };
  // Keep the event loop available for the local API during HTTP requests.
  const run = promisify(execFile);
  const cli = async (...args) => console.log((await run(binary, args, { env })).stdout.trim());
  await cli('emit', '--amount', '100000', '--pix');
  await cli('emit', '--amount', '50000', '--pix', '--split', 'percent:10');
  await cli('export', '--out', 'demo.ovb');
  const { issuerFingerprint } = await (await fetch(url + '/health')).json();
  await cli('tamper', 'demo.ovb', '--out', 'demo-tampered.ovb');
  const report = JSON.parse(execFileSync(binary, ['verify', 'demo.ovb', '--issuer', issuerFingerprint,
    '--verifier', 'apps/verifier-web/src/wasm/evidence_wasm_bg.wasm']));
  console.log(`PASS · ${report.steps_passed}/44 checagens · ${report.receipts.length} recibos`);
  console.log(`Fingerprint para a demo: ${issuerFingerprint}`);
} finally {
  if (server) await new Promise(resolve => server.close(resolve));
  close?.();
  await rm(state, { recursive: true, force: true });
}
