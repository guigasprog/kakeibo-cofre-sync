'use strict';
/* Service worker do Kakeibo Cofre: só guarda a "casca" do app (HTML, ícones).
 * Nunca intercepta /api/ e nunca guarda dados do usuário (eles ficam cifrados no IndexedDB). */
const CACHE = 'kakeibo-__BUILD__';          // o servidor troca o marcador pelo hash do app: cada versão nova limpa a anterior
const SHELL = ['/', '/manifest.webmanifest', '/icons/icon-192.png', '/icons/icon-512.png', '/icons/apple-touch-icon.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k.startsWith('kakeibo-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== location.origin || url.pathname.startsWith('/api/') || url.pathname === '/sw.js') return;
  e.respondWith(req.mode === 'navigate' ? networkFirst(req) : cacheFirst(req));
});
async function networkFirst(req) {          // online: sempre a versão mais nova; offline/lento: cópia local
  const cache = await caches.open(CACHE);
  try {
    const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), 4000);
    const res = await fetch(req, { signal: ctl.signal }); clearTimeout(t);
    if (res.ok) cache.put('/', res.clone());
    return res;
  } catch (err) {
    return (await cache.match('/')) || new Response('Sem conexão e sem cópia local do app.', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  }
}
async function cacheFirst(req) {
  const cache = await caches.open(CACHE), hit = await cache.match(req);
  if (hit) return hit;
  const res = await fetch(req);
  if (res.ok) cache.put(req, res.clone());
  return res;
}
