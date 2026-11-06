import { test, expect } from '@playwright/test';
import { once } from 'node:events';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import { join } from 'node:path';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createApp } from '../apps/ingestion-api/server.mjs';

const exec = promisify(execFile);
const cli = join('target', 'release', process.platform === 'win32' ? 'evidence-cli.exe' : 'evidence-cli');

for (const width of [1280, 390, 768]) {
  test(`Pix → API → bundle → PASS e FAIL offline (${width}px)`, async ({ page, context }) => {
    await page.setViewportSize({ width, height: 950 });
    const messages = [];
    page.on('pageerror', error => messages.push(error.message));
    const directory = await mkdtemp(join(tmpdir(), 'arkhe-browser-'));
    const path = join(directory, 'demo.ovb');
    const { app, close } = createApp({ database: ':memory:' });
    const server = app.listen(0, '127.0.0.1');
    await once(server, 'listening');
    try {
      const url = `http://127.0.0.1:${server.address().port}`;
      const env = { ...process.env, ARKHE_API_URL: url };
      await exec(cli, ['emit', '--amount', '100000', '--pix'], { env });
      await exec(cli, ['emit', '--amount', '50000', '--pix', '--split', 'percent:10'], { env });
      await exec(cli, ['export', '--out', path], { env });
      const health = await (await fetch(url + '/health')).json();
      expect(health.receipts).toBe(2);

      await page.goto('/');
      await expect(page.getByText('Disponível offline')).toBeVisible();
      await context.setOffline(true);
      await page.reload();
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
      const chooser = page.getByRole('button', { name: 'Selecionar pacote .ovb' });
      if (width === 390) {
        const transfer = await page.evaluateHandle(({ bytes }) => {
          const data = new DataTransfer();
          data.items.add(new File([new Uint8Array(bytes)], 'demo.ovb'));
          return data;
        }, { bytes: Array.from(await readFile(path)) });
        await chooser.locator('..').dispatchEvent('drop', { dataTransfer: transfer });
      } else {
        await chooser.focus();
        const selected = page.waitForEvent('filechooser');
        await page.keyboard.press('Enter');
        await (await selected).setFiles(path);
      }
      await page.getByLabel('Fingerprint do emissor').fill(health.issuerFingerprint);
      const start = Date.now();
      await page.getByRole('button', { name: 'Verificar pacote' }).click();
      await expect(page.getByText('44/44 checagens', { exact: false })).toBeVisible({ timeout: 25_000 });
      console.log(`PASS ${width}px em ${Date.now() - start} ms`);
      await expect(page.getByText('Fingerprint do emissor confirmado.')).toBeVisible();
      await expect(page.getByText('Split simulado')).toBeVisible();
      await page.getByText('Split simulado').click();
      await expect(page.getByText(/10% · R\$\s*50,00/)).toBeVisible();
      await expect(page.getByText(/Folha 2 de 2/)).toBeVisible();
      if (width === 1280 && process.env.ARKHE_SCREENSHOTS) {
        await page.screenshot({ path: 'test-results/verifier-pass.png', fullPage: true });
      }

      const tamper = Date.now();
      await page.getByRole('button', { name: 'Simular adulteração' }).click();
      await expect(page.getByText('tamanho ou digest divergente em receipts/0.cbor')).toBeVisible({ timeout: 4_500 });
      await expect(page.locator('li', { hasText: 'Integridade dos arquivos' })).toContainText('FAIL');
      expect(Date.now() - tamper).toBeLessThan(5000);
      console.log(`FAIL ${width}px em ${Date.now() - tamper} ms`);
      expect(messages).toEqual([]);
    } finally {
      await new Promise(resolve => server.close(resolve));
      close();
      await rm(directory, { recursive: true, force: true });
    }
  });
}
