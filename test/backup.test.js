
'use strict';
// Testes da ferramenta de backup: snapshot, verify, restore, prune.
const os = require('os'), fs = require('fs'), path = require('path'), assert = require('assert'), zlib = require('zlib');
const { spawnSync } = require('child_process');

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

const TOOL = path.join(__dirname, '..', 'tools', 'backup.js');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kcb-')), DATA = path.join(tmp, 'data'), OUT = path.join(tmp, 'out'), RESTORED = path.join(tmp, 'restored');
fs.mkdirSync(DATA);
const run = (...a) => spawnSync('node', [TOOL, ...a], { encoding: 'utf8', env: { ...process.env, DATA_DIR: DATA, BACKUP_DIR: OUT } });
let n = 0; const ok = m => console.log('  ok ' + (++n) + ' - ' + m);

async function makeVault(pass, nRec) {
  const vault = await createVault(pass), K = await unlockVault(pass, vault), vid = await vaultId(vault);
  const records = {}; let seq = 0;
  for (let i = 0; i < nRec; i++) { const r = await sealRecord(K, 'r' + i, 'tx', { amount: i }, 1000 + i); records[r.id] = { ...r, seq: ++seq }; }
  const tomb = await sealTomb(K, 'r0', 'tx', 5000); records.r0 = { ...tomb, seq: ++seq };
  fs.writeFileSync(path.join(DATA, vid + '.json'), JSON.stringify({ vid, sigPub: vault.sigPub, seq, records }));
  return { vid, K };
}

(async () => {
  const a = await makeVault('senha-do-cofre-a-111', 6), b = await makeVault('senha-do-cofre-b-222', 3);

  let r = run('verify'); assert.strictEqual(r.status, 0, r.stdout + r.stderr); assert.ok(/íntegro \(2 cofre\(s\), 9 registros/.test(r.stdout)); ok('verify: dados vivos íntegros (2 cofres, 9 registros, incluindo uma exclusão)');

  r = run('snapshot', '--no-prune'); assert.strictEqual(r.status, 0, r.stdout + r.stderr);
  const files = fs.readdirSync(OUT); const gz = files.find(f => f.endsWith('.json.gz')); assert.ok(gz && files.includes(gz + '.sha256')); ok('snapshot gera .json.gz e .sha256');
  assert.strictEqual(fs.statSync(path.join(OUT, gz)).mode & 0o077, 0); ok('backup criado com permissão restrita (0600)');
  const bundle = JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(OUT, gz))).toString());
  assert.deepStrictEqual(Object.keys(bundle.vaults).sort(), [a.vid, b.vid].sort()); ok('snapshot contém os 2 cofres');

  r = run('verify', '--file', path.join(OUT, gz)); assert.strictEqual(r.status, 0, r.stdout); ok('verify --file: backup íntegro');

  // restauração para pasta nova e comparação byte a byte
  r = run('restore', '--file', path.join(OUT, gz), '--to', RESTORED); assert.strictEqual(r.status, 0, r.stdout + r.stderr);
  for (const v of [a, b]) assert.strictEqual(fs.readFileSync(path.join(RESTORED, v.vid + '.json'), 'utf8'), fs.readFileSync(path.join(DATA, v.vid + '.json'), 'utf8'));
  ok('restore recria os cofres idênticos aos originais');
  r = run('restore', '--file', path.join(OUT, gz), '--to', RESTORED); assert.notStrictEqual(r.status, 0); ok('restore recusa sobrescrever sem --force');
  r = run('restore', '--file', path.join(OUT, gz), '--to', RESTORED, '--force'); assert.strictEqual(r.status, 0); ok('restore --force sobrescreve');
  r = run('restore', '--to', path.join(tmp, 'r2')); assert.strictEqual(r.status, 0); assert.ok(fs.existsSync(path.join(tmp, 'r2', a.vid + '.json'))); ok('restore sem --file usa o backup mais recente');

  // backup adulterado (conteúdo alterado, sidecar antigo)
  const evil = path.join(OUT, 'kakeibo-20200101-000000.json.gz'); fs.copyFileSync(path.join(OUT, gz), evil); fs.copyFileSync(path.join(OUT, gz + '.sha256'), evil + '.sha256');
  const buf = fs.readFileSync(evil); buf[buf.length - 12] ^= 0xff; fs.writeFileSync(evil, buf);
  r = run('verify', '--file', evil); assert.strictEqual(r.status, 2); assert.ok(/não confere com o \.sha256|ilegível/.test(r.stderr)); ok('arquivo de backup alterado é detectado (sha256)');
  fs.unlinkSync(evil + '.sha256'); fs.unlinkSync(evil);

  // backup com conteúdo adulterado MAS sidecar recalculado: assinaturas pegam
  const forged = JSON.parse(JSON.stringify(bundle)); const vt = JSON.parse(forged.vaults[a.vid]); vt.records.r3.ct = Buffer.from('adulterado-adulterado').toString('base64'); forged.vaults[a.vid] = JSON.stringify(vt);
  const gz2 = zlib.gzipSync(Buffer.from(JSON.stringify(forged))); const f2 = path.join(OUT, 'kakeibo-20200102-000000.json.gz');
  fs.writeFileSync(f2, gz2); fs.writeFileSync(f2 + '.sha256', require('crypto').createHash('sha256').update(gz2).digest('hex') + '  x\n');
  r = run('verify', '--file', f2); assert.strictEqual(r.status, 2); assert.ok(/registro r3: assinatura inválida/.test(r.stdout)); ok('registro adulterado dentro do backup é detectado pelas assinaturas');
  r = run('restore', '--file', f2, '--to', path.join(tmp, 'r3')); assert.strictEqual(r.status, 2); assert.ok(!fs.existsSync(path.join(tmp, 'r3', a.vid + '.json'))); ok('restore recusa backup com assinatura inválida');
  fs.unlinkSync(f2); fs.unlinkSync(f2 + '.sha256');

  // dado vivo corrompido: verify falha e snapshot aborta
  const live = path.join(DATA, a.vid + '.json'), orig = fs.readFileSync(live, 'utf8'), j = JSON.parse(orig); j.records.r2.wk = j.records.r1.wk; fs.writeFileSync(live, JSON.stringify(j));
  r = run('verify'); assert.strictEqual(r.status, 2); ok('verify detecta corrupção nos dados vivos');
  const before = fs.readdirSync(OUT).length; r = run('snapshot', '--no-prune'); assert.strictEqual(r.status, 2); assert.strictEqual(fs.readdirSync(OUT).length, before); ok('snapshot aborta (sem criar arquivo) se o dado vivo está corrompido');
  fs.writeFileSync(live, orig);

  // retenção: 60 dias de backups diários
  fs.rmSync(OUT, { recursive: true }); fs.mkdirSync(OUT);
  const base = Date.UTC(2026, 10, 26, 3, 0, 0), p2 = x => String(x).padStart(2, '0');
  for (let i = 0; i < 60; i++) { const d = new Date(base - i * 864e5), nm = 'kakeibo-' + d.getUTCFullYear() + p2(d.getUTCMonth() + 1) + p2(d.getUTCDate()) + '-030000.json.gz'; fs.writeFileSync(path.join(OUT, nm), 'x'); fs.writeFileSync(path.join(OUT, nm + '.sha256'), 'x'); }
  r = run('prune', '--keep-daily', '3', '--keep-weekly', '2', '--keep-monthly', '2', '--dry-run'); assert.strictEqual(fs.readdirSync(OUT).length, 120); ok('prune --dry-run não apaga nada');
  r = run('prune', '--keep-daily', '3', '--keep-weekly', '2', '--keep-monthly', '2'); assert.strictEqual(r.status, 0, r.stderr);
  const left = fs.readdirSync(OUT).filter(f => f.endsWith('.gz')).sort().reverse();
  assert.ok(left.length >= 3 && left.length <= 7, 'restaram ' + left.length);
  assert.deepStrictEqual(left.slice(0, 3), ['kakeibo-20261126-030000.json.gz', 'kakeibo-20261125-030000.json.gz', 'kakeibo-20261124-030000.json.gz']);
  assert.ok(!fs.readdirSync(OUT).some(f => f.startsWith('kakeibo-20260930')) , 'backup de 2 meses atrás deveria ter sido removido');
  assert.strictEqual(fs.readdirSync(OUT).filter(f => f.endsWith('.sha256')).length, left.length); ok('prune mantém os 3 dias mais novos + semanas/meses recentes (' + left.length + ' arquivos) e remove os .sha256 junto');

  console.log('\nTodos os ' + n + ' testes de backup passaram.'); process.exit(0);
})().catch(e => { console.error('FALHOU:', e); process.exit(1); });
