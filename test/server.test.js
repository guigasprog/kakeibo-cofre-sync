
'use strict';
// Teste de protocolo: servidor real + criptografia idêntica à do cliente.
const os = require('os'), fs = require('fs'), path = require('path'), assert = require('assert');
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'kcs-'));
process.env.INVITE_CODE = 'convite-123';
process.env.ALLOWED_ORIGIN = 'https://site.exemplo';
const { server } = require('../server.js');

const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = u8 => { const a = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8); let s = ''; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const PBKDF2_ITER = 600000;
const RSA_GEN = { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
const RSA_IMP = { name: 'RSA-OAEP', hash: 'SHA-256' };
const EC_GEN = { name: 'ECDSA', namedCurve: 'P-256' };
const SIGN_ALG = { name: 'ECDSA', hash: 'SHA-256' };
const PRIV_AAD = enc.encode('kakeibo:priv:v1');
const recAAD = (id, t) => enc.encode('kakeibo:rec:v1:' + t + ':' + id);

async function kekFrom(pass, salt, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function sealPrivate(pass, obj, iter = PBKDF2_ITER) {
  const salt = rnd(16), iv = rnd(12), kek = await kekFrom(pass, salt, iter);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: PRIV_AAD }, kek, enc.encode(JSON.stringify(obj)));
  return { salt: b64(salt), iter, iv: b64(iv), ct: b64(ct) };
}
async function openPrivate(pass, bundle) {
  const kek = await kekFrom(pass, unb64(bundle.salt), bundle.iter);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(bundle.iv), additionalData: PRIV_AAD }, kek, unb64(bundle.ct));
  return JSON.parse(dec.decode(pt));
}
async function createVault(pass) {
  const ep = await crypto.subtle.generateKey(RSA_GEN, true, ['encrypt', 'decrypt']);
  const sp = await crypto.subtle.generateKey(EC_GEN, true, ['sign', 'verify']);
  const ex = async (f, k) => new Uint8Array(await crypto.subtle.exportKey(f, k));
  const priv = await sealPrivate(pass, { enc: b64(await ex('pkcs8', ep.privateKey)), sig: b64(await ex('pkcs8', sp.privateKey)) });
  return { v: 1, encPub: b64(await ex('spki', ep.publicKey)), sigPub: b64(await ex('spki', sp.publicKey)), priv, created: Date.now() };
}
async function unlockVault(pass, vault) {
  const p = await openPrivate(pass, vault.priv);
  return {
    encPriv: await crypto.subtle.importKey('pkcs8', unb64(p.enc), RSA_IMP, false, ['decrypt']),
    sigPriv: await crypto.subtle.importKey('pkcs8', unb64(p.sig), EC_GEN, false, ['sign']),
    encPub: await crypto.subtle.importKey('spki', unb64(vault.encPub), RSA_IMP, false, ['encrypt']),
    sigPub: await crypto.subtle.importKey('spki', unb64(vault.sigPub), EC_GEN, false, ['verify'])
  };
}
async function rewrapVault(vault, oldPass, newPass) {
  const p = await openPrivate(oldPass, vault.priv);
  return Object.assign({}, vault, { priv: await sealPrivate(newPass, p) });
}
const uBytes = u => enc.encode('u:' + u);
async function sealRecord(K, id, t, obj, u = Date.now()) {
  const dek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  const iv = rnd(12), aad = recAAD(id, t);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, dek, enc.encode(JSON.stringify(obj))));
  const wk = new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, K.encPub, await crypto.subtle.exportKey('raw', dek)));
  const sig = new Uint8Array(await crypto.subtle.sign(SIGN_ALG, K.sigPriv, concat(aad, iv, ct, wk, uBytes(u))));
  return { id, t, u, iv: b64(iv), ct: b64(ct), wk: b64(wk), sig: b64(sig) };
}
async function sealTomb(K, id, t, u = Date.now()) {
  const sig = new Uint8Array(await crypto.subtle.sign(SIGN_ALG, K.sigPriv, concat(recAAD(id, t), enc.encode('del'), uBytes(u))));
  return { id, t, u, del: true, sig: b64(sig) };
}
const verifyTomb = (K, r) => crypto.subtle.verify(SIGN_ALG, K.sigPub, unb64(r.sig), concat(recAAD(r.id, r.t), enc.encode('del'), uBytes(r.u)));
async function openRecord(K, r) {
  const iv = unb64(r.iv), ct = unb64(r.ct), wk = unb64(r.wk), aad = recAAD(r.id, r.t);
  const msg = r.u == null ? concat(aad, iv, ct, wk) : concat(aad, iv, ct, wk, uBytes(r.u));
  if (!(await crypto.subtle.verify(SIGN_ALG, K.sigPub, unb64(r.sig), msg))) throw new Error('assinatura inválida');
  const raw = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, K.encPriv, wk);
  const dek = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, dek, ct)));
}
async function vaultId(vault) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', unb64(vault.sigPub)))).map(x => x.toString(16).padStart(2, '0')).join('');
}
async function fingerprint(vault) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', unb64(vault.encPub)));
  return Array.from(h.slice(0, 16)).map(x => x.toString(16).padStart(2, '0')).join('').match(/.{4}/g).join(' ');
}

let base;
const call = async (p, body, token) => {
  const r = await fetch(base + p, { method: p === '/api/health' ? 'GET' : 'POST', headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) }, body: p === '/api/health' ? undefined : JSON.stringify(body || {}) });
  return { status: r.status, body: await r.json() };
};
async function login(K, vault) {
  const vid = await vaultId(vault);
  const ch = await call('/api/challenge', { vid });
  if (ch.status !== 200) return { ch };
  const sig = b64(new Uint8Array(await crypto.subtle.sign(SIGN_ALG, K.sigPriv, enc.encode('kakeibo-auth:' + ch.body.nonce))));
  return { vid, nonce: ch.body.nonce, sig, auth: await call('/api/auth', { vid, nonce: ch.body.nonce, sig }) };
}
let n = 0; const ok = (name) => console.log('  ok ' + (++n) + ' - ' + name);

(async () => {
  await new Promise(r => server.listen(0, '127.0.0.1', r)); base = 'http://127.0.0.1:' + server.address().port;
  const pass = 'senha-de-teste-bem-longa';
  const vault = await createVault(pass), K = await unlockVault(pass, vault), vid = await vaultId(vault);

  assert.strictEqual((await call('/api/health')).status, 200); ok('health');
  assert.strictEqual((await call('/api/challenge', { vid })).status, 404); ok('cofre desconhecido → 404');
  { const o = { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: 'https://site.exemplo' }, body: JSON.stringify({ vid }) };
    const r1 = await fetch(base + '/api/challenge', o); assert.strictEqual(r1.status, 404); assert.strictEqual(r1.headers.get('access-control-allow-origin'), 'https://site.exemplo');
    const pf = await fetch(base + '/api/sync', { method: 'OPTIONS', headers: { Origin: 'https://site.exemplo', 'Access-Control-Request-Method': 'POST' } }); assert.strictEqual(pf.status, 204); assert.strictEqual(pf.headers.get('access-control-allow-origin'), 'https://site.exemplo');
    const r2 = await fetch(base + '/api/challenge', { ...o, headers: { ...o.headers, Origin: 'https://outro.exemplo' } }); assert.strictEqual(r2.headers.get('access-control-allow-origin'), null);
    ok('CORS: site autorizado recebe o cabeçalho até nos erros (404); preflight ok; outro domínio não recebe'); }
  assert.strictEqual((await call('/api/register', { vid, sigPub: vault.sigPub, invite: 'errado' })).status, 403); ok('convite errado recusado');
  assert.strictEqual((await call('/api/register', { vid: 'a'.repeat(64), sigPub: vault.sigPub, invite: 'convite-123' })).status, 400); ok('vid que não confere com a chave recusado');
  assert.strictEqual((await call('/api/register', { vid, sigPub: vault.sigPub, invite: 'convite-123' })).status, 200); ok('cadastro com convite');
  assert.strictEqual((await call('/api/register', { vid, sigPub: vault.sigPub, invite: 'convite-123' })).status, 409); ok('cadastro duplicado → 409');

  // autenticação
  const a = await login(K, vault); assert.strictEqual(a.auth.status, 200); const token = a.auth.body.token; ok('login por assinatura de desafio');
  assert.strictEqual((await call('/api/auth', { vid, nonce: a.nonce, sig: a.sig })).status, 401); ok('nonce é de uso único (replay recusado)');
  const other = await createVault('outra-senha-qualquer-1'), Ko = await unlockVault('outra-senha-qualquer-1', other);
  const ch = await call('/api/challenge', { vid });
  const forged = b64(new Uint8Array(await crypto.subtle.sign(SIGN_ALG, Ko.sigPriv, enc.encode('kakeibo-auth:' + ch.body.nonce))));
  assert.strictEqual((await call('/api/auth', { vid, nonce: ch.body.nonce, sig: forged })).status, 401); ok('assinatura de outra chave recusada');
  assert.strictEqual((await call('/api/sync', { since: 0, push: [] })).status, 401); ok('sync sem token → 401');

  // push / pull
  const r1 = await sealRecord(K, 't1', 'tx', { amount: 10, note: 'segredo-do-cliente' }, 1000);
  const r2 = await sealRecord(K, 'c1', 'acc', { name: 'Conta' }, 1000);
  let s = await call('/api/sync', { since: 0, push: [r1, r2] }, token);
  assert.strictEqual(s.body.accepted, 2); assert.strictEqual(s.body.rejected, 0); ok('push de 2 registros válidos');
  const raw = fs.readFileSync(path.join(process.env.DATA_DIR, vid + '.json'), 'utf8');
  assert.ok(!raw.includes('segredo-do-cliente') && !raw.includes('Conta"')); ok('disco do servidor não contém texto em claro');

  const bad = Object.assign({}, r1, { id: 't2' });                      // reaproveita cifra com outro id
  const bad2 = Object.assign({}, r1, { ct: b64(Uint8Array.from(unb64(r1.ct), (x, i) => i ? x : x ^ 1)) });
  const foreign = await sealRecord(Ko, 't3', 'tx', { x: 1 }, 1000);       // assinado por outro cofre
  const futuro = await sealRecord(K, 't4', 'tx', { x: 1 }, Date.now() + 10 * 864e5);
  s = await call('/api/sync', { since: 0, push: [bad, bad2, foreign, futuro, { id: '../x', t: 'tx' }, null] }, token);
  assert.strictEqual(s.body.accepted, 0); assert.strictEqual(s.body.rejected, 6); ok('forjados, adulterados, de outro cofre, futuros e malformados: todos recusados');

  // segundo dispositivo puxa tudo
  s = await call('/api/sync', { since: 0, push: [] }, token);
  assert.strictEqual(s.body.records.length, 2);
  const got = await openRecord(K, s.body.records.find(x => x.id === 't1')); assert.strictEqual(got.note, 'segredo-do-cliente'); ok('segundo aparelho puxa e decifra');

  // conflito: última escrita vence
  const old = await sealRecord(K, 't1', 'tx', { amount: 1 }, 500), neu = await sealRecord(K, 't1', 'tx', { amount: 99 }, 2000);
  s = await call('/api/sync', { since: 0, push: [old] }, token);
  assert.strictEqual(s.body.accepted, 0); assert.strictEqual(s.body.records.find(x => x.id === 't1').u, 1000); ok('escrita mais antiga não sobrescreve; cliente recebe a versão atual');
  s = await call('/api/sync', { since: 0, push: [neu] }, token); assert.strictEqual(s.body.accepted, 1); ok('escrita mais nova vence');

  // lápide (exclusão)
  const tomb = await sealTomb(K, 't1', 'tx', 3000);
  s = await call('/api/sync', { since: 0, push: [tomb] }, token); assert.strictEqual(s.body.accepted, 1);
  s = await call('/api/sync', { since: 0, push: [] }, token);
  assert.ok(s.body.records.find(x => x.id === 't1').del === true); assert.ok(await verifyTomb(K, s.body.records.find(x => x.id === 't1'))); ok('exclusão propaga como lápide assinada');
  const fakeTomb = await sealTomb(Ko, 'c1', 'acc', 9000);
  s = await call('/api/sync', { since: 0, push: [fakeTomb] }, token); assert.strictEqual(s.body.rejected, 1); ok('lápide forjada recusada');

  // paginação incremental
  const since = (await call('/api/sync', { since: 0, push: [] }, token)).body.seq;
  const r3 = await sealRecord(K, 'n1', 'grp', { name: 'novo' }, 4000);
  await call('/api/sync', { since: 0, push: [r3] }, token);
  s = await call('/api/sync', { since, push: [] }, token); assert.deepStrictEqual(s.body.records.map(x => x.id), ['n1']); ok('pull incremental só traz o que é novo');

  // sessão encerrada e purge
  assert.strictEqual((await call('/api/purge', {}, token)).status, 200);
  assert.strictEqual((await call('/api/sync', { since: 0, push: [] }, token)).status, 401); ok('purge apaga o cofre e invalida a sessão');
  assert.ok(!fs.existsSync(path.join(process.env.DATA_DIR, vid + '.json'))); ok('arquivo do cofre removido do disco');

  // PWA: manifesto, service worker, ícones
  const mf = await fetch(base + '/manifest.webmanifest'); assert.strictEqual(mf.status, 200); assert.ok(mf.headers.get('content-type').startsWith('application/manifest+json'));
  const mj = await mf.json(); assert.strictEqual(mj.display, 'standalone'); assert.ok(mj.icons.some(i => i.purpose === 'maskable')); ok('manifesto PWA válido (standalone, ícone maskable)');
  const sw = await fetch(base + '/sw.js'), swt = await sw.text();
  assert.strictEqual(sw.headers.get('service-worker-allowed'), '/'); assert.ok(!swt.includes('__BUILD__') && /kakeibo-[0-9a-f]{12}/.test(swt)); assert.strictEqual(sw.headers.get('cache-control'), 'no-cache'); ok('sw.js versionado pelo hash do app e sem cache HTTP');
  for (const i of ['icon-192', 'icon-512', 'icon-maskable-512', 'apple-touch-icon']) { const r = await fetch(base + '/icons/' + i + '.png'); assert.strictEqual(r.status, 200); assert.strictEqual(r.headers.get('content-type'), 'image/png'); } ok('ícones servidos como image/png');
  assert.strictEqual((await fetch(base + '/server.js')).status, 404); assert.strictEqual((await fetch(base + '/../package.json')).status, 404); ok('arquivos fora da lista não são servidos');
  assert.strictEqual((await fetch(base + '/?acao=despesa')).status, 200); ok('atalho /?acao=despesa serve o app');

  // CSP com hash do script
  const html = await fetch(base + '/'); const csp = html.headers.get('content-security-policy');
  assert.ok(/script-src 'sha256-[A-Za-z0-9+/=]+'/.test(csp) && !/script-src[^;]*unsafe-inline/.test(csp) && /manifest-src 'self'/.test(csp) && /worker-src 'self'/.test(csp)); ok('CSP restringe scripts por hash (sem unsafe-inline)');
  console.log('\nTodos os ' + n + ' testes passaram.'); server.close(); process.exit(0);
})().catch(e => { console.error('FALHOU:', e); process.exit(1); });
