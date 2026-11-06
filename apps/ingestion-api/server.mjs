import express from 'express';
import { spawnSync } from 'node:child_process';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
const executable = process.platform === 'win32' ? 'evidence-cli.exe' : 'evidence-cli';
const maxBundle = 16 * 1024 * 1024;

export function createApp({
  database = process.env.ARKHE_DB ?? resolve(root, '.state/track1.sqlite'),
  binary = process.env.ARKHE_CLI ?? resolve(root, 'target/release', executable),
  wasm = process.env.ARKHE_WASM ?? resolve(root, 'apps/verifier-web/src/wasm/evidence_wasm_bg.wasm'),
  secret = process.env.SIMULATOR_SECRET ?? 'arkhe-track1-loopback-only',
} = {}) {
  if (!existsSync(binary) || !existsSync(wasm)) throw new Error('Execute pnpm build antes de iniciar a API.');
  if (!secret) throw new Error('SIMULATOR_SECRET vazio.');
  if (database !== ':memory:') mkdirSync(dirname(resolve(database)), { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(database);
  db.exec(`
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, secret TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS receipts (
      leaf_index INTEGER PRIMARY KEY,
      event_id TEXT NOT NULL UNIQUE,
      receipt_id TEXT NOT NULL UNIQUE,
      root TEXT NOT NULL,
      receipt TEXT NOT NULL,
      record TEXT NOT NULL
    );
  `);
  function setting(name) {
    db.prepare('INSERT OR IGNORE INTO settings VALUES (?, ?)').run(name, randomBytes(32).toString('hex'));
    return db.prepare('SELECT secret FROM settings WHERE name = ?').get(name).secret;
  }
  const seed = setting('issuer');
  const pseudonymSecret = setting('pseudonym');

  function bridge(command, binaryResponse = false) {
    const result = spawnSync(binary, ['bridge'], {
      input: JSON.stringify({ ...command, seed }),
      timeout: 20_000,
      maxBuffer: maxBundle,
      windowsHide: true,
    });
    if (result.error) throw result.error;
    if (result.status !== 0) {
      const reason = result.stderr.toString().trim();
      throw new Error(reason === 'invalid_event' ? reason : 'core_failure');
    }
    return binaryResponse ? result.stdout : JSON.parse(result.stdout.toString());
  }
  const { issuerFingerprint } = bridge({ operation: 'issuer' });
  const app = express();
  app.disable('x-powered-by');
  // The simulator and export endpoints are a local demo boundary.
  app.use((req, res, next) => {
    const host = req.get('host') ?? '';
    if (!/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(host) || req.get('sec-fetch-site') === 'cross-site') {
      return res.status(403).json({ error: 'loopback_only' });
    }
    next();
  });
  app.get('/health', (_req, res) => res.json({
    status: 'ok', issuerFingerprint,
    receipts: db.prepare('SELECT count(*) AS count FROM receipts').get().count,
  }));
  app.post('/webhook', express.raw({ type: 'application/json', limit: '64kb', inflate: false }), (req, res) => {
    if (!Buffer.isBuffer(req.body)) return res.status(415).json({ error: 'expected_application_json' });
    const signature = req.get('x-simulator-signature') ?? '';
    const expected = createHmac('sha256', secret).update(req.body).digest();
    if (req.get('x-provider-id') !== 'simulator' || !/^[a-f0-9]{64}$/.test(signature)
      || !timingSafeEqual(expected, Buffer.from(signature, 'hex'))) {
      return res.status(401).json({ error: 'invalid_signature' });
    }

    db.exec('BEGIN IMMEDIATE');
    try {
      const records = db.prepare('SELECT record FROM receipts ORDER BY leaf_index').all().map(row => row.record);
      const result = bridge({ operation: 'ingest', raw: req.body.toString('hex'), signature,
        secret, pseudonym_secret: pseudonymSecret, records });
      const existing = db.prepare('SELECT receipt_id, leaf_index, root FROM receipts WHERE event_id = ?').get(result.eventId);
      if (existing) {
        db.exec('COMMIT');
        return res.json({ receiptId: existing.receipt_id, mmrLeafIndex: existing.leaf_index,
          mmrRoot: existing.root, deduplicated: true });
      }
      if (result.capacity) {
        db.exec('ROLLBACK');
        return res.status(409).json({ error: 'demo_capacity_reached' });
      }
      db.prepare('INSERT INTO receipts VALUES (?, ?, ?, ?, ?, ?)').run(
        result.mmrLeafIndex, result.eventId, result.receiptId, result.mmrRoot, result.receipt, result.record);
      db.exec('COMMIT');
      return res.json({ receiptId: result.receiptId, mmrLeafIndex: result.mmrLeafIndex,
        mmrRoot: result.mmrRoot, deduplicated: false });
    } catch (error) {
      db.exec('ROLLBACK');
      if (error.message === 'invalid_event') return res.status(400).json({ error: 'invalid_event' });
      throw error;
    }
  });
  app.post('/export', (_req, res) => {
    const receipts = db.prepare('SELECT receipt FROM receipts ORDER BY leaf_index').all().map(row => row.receipt);
    if (receipts.length === 0) return res.status(409).json({ error: 'no_receipts' });
    const bundle = bridge({ operation: 'export', receipts, wasm_path: wasm }, true);
    res.set('Cache-Control', 'no-store').attachment('demo.ovb').type('application/octet-stream').send(bundle);
  });
  app.use((error, _req, res, _next) => {
    const status = [400, 413, 415].includes(error.status) ? error.status : 500;
    res.status(status).json({ error: status === 500 ? 'internal_error' : 'invalid_request' });
  });
  return { app, close: () => db.close() };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 3000);
  const { app } = createApp();
  app.listen(port, '127.0.0.1', () => console.log(`Arkhe Ingestion API · http://127.0.0.1:${port}`));
}
