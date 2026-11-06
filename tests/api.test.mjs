import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { execFileSync } from 'node:child_process';
import { createApp } from '../apps/ingestion-api/server.mjs';

const secret = 'integration-test-secret';
const binary = join('target', 'release', process.platform === 'win32' ? 'evidence-cli.exe' : 'evidence-cli');
const wasm = 'apps/verifier-web/src/wasm/evidence_wasm_bg.wasm';
const data = {
  event_id: 'evt_00000000000000000000000000000001', event_type: 'PAYMENT_SETTLED',
  occurred_at: 1, amount: 100000, currency: 'BRL', payment_method: 'PIX',
  status: 'SETTLED', end_to_end_id: 'demo-private-end-to-end', txid: 'demo-private-txid',
};
async function run(database) {
  const { app, close } = createApp({ database, secret });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, close: () => new Promise(resolve => server.close(() => { close(); resolve(); })) };
}

function webhook(url, data, badSignature = false) {
  const body = JSON.stringify(data);
  const signature = badSignature ? '00'.repeat(32) : createHmac('sha256', secret).update(body).digest('hex');
  return fetch(url + '/webhook', { method: 'POST', body, headers: {
    'content-type': 'application/json', 'x-provider-id': 'simulator', 'x-simulator-signature': signature,
  } });
}

test('authenticates, deduplicates concurrently and after restart, exports without raw identifiers', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'arkhe-track1-'));
  const database = join(directory, 'state.sqlite');
  let server;
  try {
    server = await run(database);
    assert.equal((await fetch(server.url + '/export', { method: 'POST' })).status, 409);
    assert.equal((await webhook(server.url, data, true)).status, 401);
    assert.equal((await webhook(server.url, { ...data, amount: 0 })).status, 400);
    const responses = await Promise.all([webhook(server.url, data), webhook(server.url, data)]);
    assert.deepEqual(responses.map(response => response.status), [200, 200]);
    const [first, second] = await Promise.all(responses.map(response => response.json()));
    assert.equal(first.receiptId, second.receiptId);
    assert.equal(first.mmrRoot, second.mmrRoot);
    assert.equal(first.mmrLeafIndex, 0);
    assert.notEqual(first.deduplicated, second.deduplicated);
    const health = await (await fetch(server.url + '/health')).json();
    assert.equal(health.receipts, 1);
    await server.close();
    server = await run(database);
    assert.equal((await (await webhook(server.url, data)).json()).receiptId, first.receiptId);
    assert.equal((await (await fetch(server.url + '/health')).json()).issuerFingerprint, health.issuerFingerprint);
    const response = await fetch(server.url + '/export', { method: 'POST' });
    assert.equal(response.status, 200);
    const bytes = Buffer.from(await response.arrayBuffer());
    assert(!bytes.includes(data.end_to_end_id));
    assert(!bytes.includes(data.txid));
    const path = join(directory, 'demo.ovb');
    await writeFile(path, bytes);
    const report = JSON.parse(execFileSync(binary, ['verify', path, '--issuer', health.issuerFingerprint, '--verifier', wasm]));
    assert.equal(report.steps_passed, 44);
    assert.equal(report.mmr_root, first.mmrRoot);
  } finally {
    if (server) await server.close();
    await rm(directory, { recursive: true, force: true });
  }
});
