import { defineConfig } from 'vite';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';

export default defineConfig({
  worker: { format: 'es' },
  build: { assetsInlineLimit: 0 },
  plugins: [{
    name: 'arkhe-offline-shell',
    apply: 'build',
    async writeBundle(options) {
      const directory = options.dir;
      const paths = (await readdir(directory, { recursive: true, withFileTypes: true }))
        .filter(entry => entry.isFile() && entry.name !== 'sw.js')
        .map(entry => resolve(entry.parentPath, entry.name).slice(resolve(directory).length + 1).replaceAll('\\', '/'))
        .sort();
      const digest = createHash('sha256');
      for (const path of paths) digest.update(await readFile(resolve(directory, path)));
      const version = digest.digest('hex').slice(0, 16);
      await writeFile(resolve(directory, 'sw.js'), `
const prefix = 'arkhe-evidence:' + self.registration.scope + ':';
const cacheName = prefix + '${version}';
const scope = self.registration.scope;
const urls = ${JSON.stringify(paths)}.map(path => new URL(path, scope).href);
self.addEventListener('install', event => {
  event.waitUntil(caches.open(cacheName).then(cache => cache.addAll(urls)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(
    keys.filter(key => key.startsWith(prefix) && key !== cacheName).map(key => caches.delete(key))
  )).then(() => self.clients.claim()));
});
self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET') return;
  const url = event.request.mode === 'navigate' && event.request.url === scope
    ? new URL('index.html', scope).href : event.request.url;
  if (urls.includes(url)) {
    event.respondWith(caches.open(cacheName).then(cache => cache.match(url))
      .then(response => response || fetch(event.request)));
  }
});
`);
    },
  }],
});
