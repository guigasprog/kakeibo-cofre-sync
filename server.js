#!/usr/bin/env node
'use strict';
/*
 * Kakeibo Cofre — servidor de sincronização "cego".
 * - Guarda apenas registros cifrados (AES-GCM + RSA-OAEP) e assinados (ECDSA P-256).
 * - Nunca recebe senha nem chave privada.
 * - Autenticação por desafio: o cliente assina um nonce com a chave ECDSA; o servidor
 *   confere com a chave pública registrada. O identificador do cofre é o SHA-256 dessa chave.
 * - Toda escrita é verificada: registros sem assinatura válida são recusados.
 * Sem dependências externas (Node >= 18).
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 8787;
const HOST = process.env.HOST || '127.0.0.1';
const DATA = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const INVITE = process.env.INVITE_CODE || '';          // se definido, exigido no cadastro de novos cofres
const ORIGIN = process.env.ALLOWED_ORIGIN || '';       // CORS opcional (padrão: mesma origem)
const TRUST_PROXY = process.env.TRUST_PROXY === '1';   // usar X-Forwarded-For atrás de proxy reverso
const MAX_BODY = 6 * 1024 * 1024, MAX_RECORDS = 100000, MAX_FIELD = 48 * 1024, MAX_PUSH = 500, PAGE = 500;
const TOKEN_TTL = 30 * 60 * 1000, NONCE_TTL = 60 * 1000;
const TYPES = new Set(['acc', 'tx', 'grp', 'inc', 'goal']);
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

fs.mkdirSync(DATA, { recursive: true });

/* ---------- armazenamento ---------- */
const vaults = new Map();
const vfile = vid => path.join(DATA, vid + '.json');
function loadVault(vid) {
  if (vaults.has(vid)) return vaults.get(vid);
  const f = vfile(vid);
  if (!fs.existsSync(f)) return null;
  const j = JSON.parse(fs.readFileSync(f, 'utf8'));
  const v = { vid: j.vid, sigPub: j.sigPub, seq: j.seq || 0, records: j.records || {} };
  v.count = Object.keys(v.records).length;
  v.key = crypto.createPublicKey({ key: Buffer.from(v.sigPub, 'base64'), format: 'der', type: 'spki' });
  vaults.set(vid, v);
  return v;
}
function saveVault(v) {
  const f = vfile(v.vid), tmp = f + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify({ vid: v.vid, sigPub: v.sigPub, seq: v.seq, records: v.records }), { mode: 0o600 });
  fs.renameSync(tmp, f);
}

/* ---------- verificação ---------- */
function verifyP1363(key, msg, sigB64) {
  try { return crypto.verify('sha256', msg, { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(sigB64, 'base64')); }
  catch (e) { return false; }
}
function recordOk(v, r) {
  if (!r || typeof r !== 'object') return false;
  if (typeof r.id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(r.id) || !TYPES.has(r.t)) return false;
  const u = r.u == null ? null : r.u;
  if (u !== null && (!Number.isSafeInteger(u) || u < 0 || u > Date.now() + 864e5)) return false;
  const f = k => typeof r[k] === 'string' && r[k].length > 0 && r[k].length <= MAX_FIELD && B64.test(r[k]);
  const aad = Buffer.from('kakeibo:rec:v1:' + r.t + ':' + r.id);
  if (r.del === true) {
    if (u === null || !f('sig')) return false;
    return verifyP1363(v.key, Buffer.concat([aad, Buffer.from('del'), Buffer.from('u:' + u)]), r.sig);
  }
  if (!f('iv') || !f('ct') || !f('wk') || !f('sig')) return false;
  const parts = [aad, Buffer.from(r.iv, 'base64'), Buffer.from(r.ct, 'base64'), Buffer.from(r.wk, 'base64')];
  if (u !== null) parts.push(Buffer.from('u:' + u));
  return verifyP1363(v.key, Buffer.concat(parts), r.sig);
}
const clean = r => r.del === true
  ? { id: r.id, t: r.t, u: r.u, del: true, sig: r.sig }
  : { id: r.id, t: r.t, ...(r.u == null ? {} : { u: r.u }), iv: r.iv, ct: r.ct, wk: r.wk, sig: r.sig };

/* ---------- sessões, limites ---------- */
const nonces = new Map(), tokens = new Map(), hits = new Map(), fails = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [k, x] of nonces) if (x.exp < now) nonces.delete(k);
  for (const [k, x] of tokens) if (x.exp < now) tokens.delete(k);
  for (const [k, x] of hits) if (x.reset < now) hits.delete(k);
  for (const [k, x] of fails) if (x.reset < now) fails.delete(k);
}, 30000).unref();
function bump(map, ip, limit) {
  const now = Date.now(); let x = map.get(ip);
  if (!x || x.reset < now) { x = { n: 0, reset: now + 60000 }; map.set(ip, x); }
  return ++x.n <= limit;
}
const clientIp = req => (TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || '?';
const err = (status, msg) => Object.assign(new Error(msg), { status });
const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

/* ---------- rotas da API ---------- */
function authed(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  const t = m && tokens.get(m[1]);
  if (!t || t.exp < Date.now()) throw err(401, 'sessão expirada');
  const v = loadVault(t.vid);
  if (!v) throw err(401, 'cofre não encontrado');
  return v;
}
const routes = {
  '/api/health': () => ({ ok: true }),

  '/api/challenge': (req, body, ip) => {
    const vid = String(body.vid || '');
    if (!/^[0-9a-f]{64}$/.test(vid)) throw err(400, 'identificador inválido');
    if (!loadVault(vid)) throw err(404, 'cofre desconhecido');
    const nonce = crypto.randomBytes(24).toString('base64url');
    nonces.set(nonce, { vid, exp: Date.now() + NONCE_TTL });
    return { nonce };
  },

  '/api/register': (req, body, ip) => {
    if (!bump(fails, ip, 10)) throw err(429, 'muitas tentativas');
    const vid = String(body.vid || ''), sigPub = String(body.sigPub || '');
    if (!/^[0-9a-f]{64}$/.test(vid) || !B64.test(sigPub) || sigPub.length > 400) throw err(400, 'dados inválidos');
    if (INVITE && !safeEq(body.invite || '', INVITE)) throw err(403, 'código de convite inválido');
    const der = Buffer.from(sigPub, 'base64');
    if (crypto.createHash('sha256').update(der).digest('hex') !== vid) throw err(400, 'identificador não confere com a chave');
    let key;
    try { key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' }); } catch (e) { throw err(400, 'chave inválida'); }
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails.namedCurve !== 'prime256v1') throw err(400, 'use ECDSA P-256');
    if (loadVault(vid)) throw err(409, 'cofre já existe');
    const v = { vid, sigPub, seq: 0, records: {}, count: 0, key };
    vaults.set(vid, v); saveVault(v);
    return { ok: true };
  },

  '/api/auth': (req, body, ip) => {
    if (!bump(fails, ip, 10)) throw err(429, 'muitas tentativas');
    const n = nonces.get(String(body.nonce || ''));
    nonces.delete(String(body.nonce || ''));                       // uso único
    if (!n || n.exp < Date.now() || n.vid !== body.vid) throw err(401, 'desafio inválido');
    const v = loadVault(n.vid);
    if (!v || typeof body.sig !== 'string' || !B64.test(body.sig) || !verifyP1363(v.key, Buffer.from('kakeibo-auth:' + body.nonce), body.sig)) throw err(401, 'assinatura inválida');
    const token = crypto.randomBytes(32).toString('base64url');
    tokens.set(token, { vid: v.vid, exp: Date.now() + TOKEN_TTL });
    fails.delete(ip);
    return { token, ttl: TOKEN_TTL / 1000 };
  },

  '/api/sync': (req, body) => {
    const v = authed(req);
    const since = Number.isSafeInteger(body.since) && body.since >= 0 ? body.since : 0;
    const push = Array.isArray(body.push) ? body.push : [];
    if (push.length > MAX_PUSH) throw err(413, 'lote grande demais');
    let accepted = 0, rejected = 0; const acceptedIds = new Set();
    for (const r of push) {
      if (!recordOk(v, r)) { rejected++; continue; }
      const cur = v.records[r.id];
      if (cur && (cur.u || 0) >= (r.u || 0)) continue;              // última escrita vence; o cliente recebe a versão mais nova abaixo
      if (!cur && v.count >= MAX_RECORDS) { rejected++; continue; }
      if (!cur) v.count++;
      v.records[r.id] = Object.assign(clean(r), { seq: ++v.seq });
      acceptedIds.add(r.id); accepted++;
    }
    if (accepted) saveVault(v);
    const newer = Object.values(v.records).filter(x => x.seq > since && !acceptedIds.has(x.id)).sort((a, b) => a.seq - b.seq);
    const page = newer.slice(0, PAGE), more = newer.length > PAGE;
    return { accepted, rejected, seq: more ? page[page.length - 1].seq : v.seq, more, records: page.map(({ seq, ...r }) => r) };
  },

  '/api/purge': (req) => {
    const v = authed(req);
    vaults.delete(v.vid);
    try { fs.unlinkSync(vfile(v.vid)); } catch (e) { /* já removido */ }
    for (const [k, t] of tokens) if (t.vid === v.vid) tokens.delete(k);
    return { ok: true };
  }
};

/* ---------- HTTP ---------- */
const PUB = path.join(__dirname, 'public');
const indexPath = path.join(PUB, 'index.html');
let indexHtml = null, csp = '', statics = {};
const STATIC_FILES = {                                           // rota → [arquivo, tipo, cache-control]
  '/manifest.webmanifest': ['manifest.webmanifest', 'application/manifest+json; charset=utf-8', 'no-cache'],
  '/sw.js': ['sw.js', 'text/javascript; charset=utf-8', 'no-cache'],
  '/icons/icon-192.png': ['icons/icon-192.png', 'image/png', 'public, max-age=604800'],
  '/icons/icon-512.png': ['icons/icon-512.png', 'image/png', 'public, max-age=604800'],
  '/icons/icon-maskable-512.png': ['icons/icon-maskable-512.png', 'image/png', 'public, max-age=604800'],
  '/icons/apple-touch-icon.png': ['icons/apple-touch-icon.png', 'image/png', 'public, max-age=604800']
};
function loadIndex() {
  indexHtml = fs.readFileSync(indexPath);
  const build = crypto.createHash('sha256').update(indexHtml).digest('hex').slice(0, 12);   // versão do app
  statics = {};
  for (const [route, [file, type, cache]] of Object.entries(STATIC_FILES)) {
    let body = fs.readFileSync(path.join(PUB, file));
    if (route === '/sw.js') body = Buffer.from(body.toString('utf8').replace(/__BUILD__/g, build));
    statics[route] = { body, type, cache };
  }
  const m = /<script>([\s\S]*?)<\/script>/.exec(indexHtml.toString('utf8'));
  const h = m ? "'sha256-" + crypto.createHash('sha256').update(m[1], 'utf8').digest('base64') + "'" : "'none'";
  csp = "default-src 'none'; script-src " + h + "; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; " +
        "connect-src 'self'; img-src 'self' data:; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
}
loadIndex();

const baseHeaders = {
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains', 'Cross-Origin-Opener-Policy': 'same-origin'
};
function send(res, status, body, extra) {
  res.writeHead(status, Object.assign({}, baseHeaders, extra));
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(err(413, 'corpo grande demais')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { reject(err(400, 'JSON inválido')); } });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = (req.url || '/').split('?')[0];
  const ip = clientIp(req);
  const cors = url.startsWith('/api/') && ORIGIN && req.headers.origin === ORIGIN       // também nas respostas de erro: sem isso o navegador esconde o 404 "cofre desconhecido"
    ? { 'Access-Control-Allow-Origin': ORIGIN, 'Access-Control-Allow-Headers': 'Content-Type, Authorization', 'Access-Control-Allow-Methods': 'POST, GET, OPTIONS', 'Access-Control-Max-Age': '600', Vary: 'Origin' } : {};
  try {
    if (url.startsWith('/api/')) {
      const json = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };
      if (req.method === 'OPTIONS') return send(res, 204, '', cors);
      if (!bump(hits, ip, 300)) throw err(429, 'muitas requisições');
      const handler = routes[url];
      if (!handler) throw err(404, 'rota não encontrada');
      if (url === '/api/health' ? req.method !== 'GET' : req.method !== 'POST') throw err(405, 'método não permitido');
      const body = req.method === 'POST' ? await readBody(req) : {};
      return send(res, 200, JSON.stringify(handler(req, body, ip)), Object.assign({}, json, cors));
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') throw err(405, 'método não permitido');
    if (url === '/' || url === '/index.html') {
      if (process.env.DEV_RELOAD === '1') loadIndex();
      return send(res, 200, req.method === 'HEAD' ? '' : indexHtml, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': csp, 'Cache-Control': 'no-cache' });
    }
    if (statics[url]) {
      const f = statics[url];
      const extra = { 'Content-Type': f.type, 'Cache-Control': f.cache };
      if (url === '/sw.js') { extra['Service-Worker-Allowed'] = '/'; extra['Content-Security-Policy'] = "default-src 'none'; connect-src 'self'"; }
      return send(res, 200, req.method === 'HEAD' ? '' : f.body, extra);
    }
    throw err(404, 'não encontrado');
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    send(res, status, JSON.stringify({ error: status === 500 ? 'erro interno' : e.message }), Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, cors));
  }
});
server.headersTimeout = 15000; server.requestTimeout = 30000;

if (require.main === module) {
  server.listen(PORT, HOST, () => console.log('Kakeibo Cofre (sync) em http://' + HOST + ':' + PORT + ' — dados em ' + DATA + (INVITE ? ' — convite exigido' : '')));
}
module.exports = { server, recordOk };
