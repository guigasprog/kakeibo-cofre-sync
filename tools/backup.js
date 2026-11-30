#!/usr/bin/env node
'use strict';
/*
 * Backup do Kakeibo Cofre (servidor de sincronização).
 *
 *   node tools/backup.js snapshot [--data DIR] [--out DIR] [--keep-daily 7] [--keep-weekly 4] [--keep-monthly 6] [--no-prune] [--allow-bad]
 *   node tools/backup.js verify   [--data DIR | --file ARQUIVO]
 *   node tools/backup.js restore  [--file ARQUIVO] --to DIR [--force]      (sem --file usa o backup mais recente)
 *   node tools/backup.js prune    [--out DIR] [--keep-daily 7] [--keep-weekly 4] [--keep-monthly 6] [--dry-run]
 *   node tools/backup.js list     [--out DIR]
 *
 * Os dados já são cifrados pelos clientes: o backup contém apenas texto cifrado e assinaturas.
 * "verify" confere, para cada cofre, que o identificador bate com a chave pública e que
 * TODA assinatura de registro e de exclusão é válida.
 * Códigos de saída: 0 ok · 1 erro de uso · 2 integridade comprometida.
 */
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const args = process.argv.slice(2), cmd = args[0];
const opt = (n, d) => { const i = args.indexOf('--' + n); return i >= 0 && args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : d; };
const flag = n => args.includes('--' + n);
const DATA = path.resolve(opt('data', process.env.DATA_DIR || path.join(__dirname, '..', 'data')));
const OUT = path.resolve(opt('out', process.env.BACKUP_DIR || path.join(__dirname, '..', 'backups')));
const KEEP = { d: Number(opt('keep-daily', 7)), w: Number(opt('keep-weekly', 4)), m: Number(opt('keep-monthly', 6)) };
process.env.DATA_DIR = DATA;                                   // o servidor lê isto ao ser carregado
const { recordOk } = require('../server.js');                  // mesma regra de verificação do servidor

const NAME = /^kakeibo-(\d{8})-(\d{6})\.json\.gz$/;
const sha = buf => crypto.createHash('sha256').update(buf).digest('hex');
const die = (msg, code = 1) => { console.error(msg); process.exit(code); };
const log = m => console.log(m);

/* ---------- verificação de um cofre ---------- */
function verifyVaultText(text, expectedVid) {
  let j;
  try { j = JSON.parse(text); } catch (e) { return { ok: false, problems: ['JSON inválido'], count: 0 }; }
  const problems = [];
  if (!/^[0-9a-f]{64}$/.test(j.vid || '')) return { ok: false, problems: ['identificador inválido'], count: 0 };
  if (expectedVid && j.vid !== expectedVid) problems.push('nome do arquivo não confere com o identificador');
  let key;
  try {
    const der = Buffer.from(j.sigPub, 'base64');
    if (sha(der) !== j.vid) problems.push('identificador não confere com a chave pública');
    key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch (e) { return { ok: false, problems: problems.concat('chave pública inválida'), count: 0 }; }
  const v = { key };
  let count = 0;
  for (const [id, r] of Object.entries(j.records || {})) {
    count++;
    if (r.id !== id) { problems.push('registro ' + id + ': id divergente'); continue; }
    if (!(r.seq <= j.seq)) problems.push('registro ' + id + ': seq inconsistente');
    if (!recordOk(v, r)) problems.push('registro ' + id + ': assinatura inválida');
  }
  return { ok: problems.length === 0, problems, count, vid: j.vid };
}
function report(vid, r) {
  log((r.ok ? '  ok    ' : '  FALHA ') + vid.slice(0, 12) + '…  ' + r.count + ' registro(s)');
  r.problems.slice(0, 5).forEach(p => log('          - ' + p));
  if (r.problems.length > 5) log('          … e mais ' + (r.problems.length - 5));
}
function liveVaults() {
  if (!fs.existsSync(DATA)) die('Pasta de dados não encontrada: ' + DATA);
  return fs.readdirSync(DATA).filter(f => /^[0-9a-f]{64}\.json$/.test(f)).map(f => [f.slice(0, 64), fs.readFileSync(path.join(DATA, f), 'utf8')]);
}

/* ---------- arquivos de backup ---------- */
function listBackups() {
  if (!fs.existsSync(OUT)) return [];
  return fs.readdirSync(OUT).filter(f => NAME.test(f)).sort().reverse().map(f => {
    const m = NAME.exec(f), d = m[1], t = m[2];
    const date = new Date(Date.UTC(+d.slice(0, 4), +d.slice(4, 6) - 1, +d.slice(6, 8), +t.slice(0, 2), +t.slice(2, 4), +t.slice(4, 6)));
    return { file: f, full: path.join(OUT, f), date, size: fs.statSync(path.join(OUT, f)).size };
  });
}
function readBundle(file) {
  const raw = fs.readFileSync(file);
  const side = file + '.sha256';
  if (fs.existsSync(side)) {
    const want = fs.readFileSync(side, 'utf8').trim().split(/\s+/)[0];
    if (want !== sha(raw)) die('ERRO: o arquivo ' + path.basename(file) + ' não confere com o .sha256 (corrompido ou alterado).', 2);
  } else log('aviso: ' + path.basename(file) + '.sha256 não encontrado; só a verificação de assinaturas será feita.');
  let b;
  try { b = JSON.parse(zlib.gunzipSync(raw).toString('utf8')); } catch (e) { die('ERRO: backup ilegível (' + e.message + ').', 2); }
  if (b.app !== 'kakeibo-cofre-backup' || b.v !== 1 || typeof b.vaults !== 'object') die('ERRO: formato de backup desconhecido.', 2);
  return b;
}

/* ---------- comandos ---------- */
function snapshot() {
  const vaults = liveVaults();
  if (!vaults.length) die('Nenhum cofre em ' + DATA + '; nada a copiar.');
  let bad = 0; const bundle = { app: 'kakeibo-cofre-backup', v: 1, created: new Date().toISOString(), vaults: {} };
  for (const [vid, text] of vaults) {
    const r = verifyVaultText(text, vid); if (!r.ok) { bad++; report(vid, r); }
    bundle.vaults[vid] = text;
  }
  if (bad && !flag('allow-bad')) die('Snapshot abortado: ' + bad + ' cofre(s) com problema de integridade. Use --allow-bad para copiar mesmo assim.', 2);
  fs.mkdirSync(OUT, { recursive: true, mode: 0o700 });
  const d = new Date(), p = n => String(n).padStart(2, '0');
  const name = 'kakeibo-' + d.getUTCFullYear() + p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + '-' + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + '.json.gz';
  const gz = zlib.gzipSync(Buffer.from(JSON.stringify(bundle)), { level: 9 });
  const full = path.join(OUT, name), tmp = full + '.tmp';
  fs.writeFileSync(tmp, gz, { mode: 0o600 }); fs.renameSync(tmp, full);
  fs.writeFileSync(full + '.sha256', sha(gz) + '  ' + name + '\n', { mode: 0o600 });
  log('Snapshot criado: ' + full + ' (' + (gz.length / 1024).toFixed(1) + ' KiB, ' + vaults.length + ' cofre(s))');
  if (!flag('no-prune')) prune();
  if (bad) process.exit(2);
}
function verify() {
  let entries, origin;
  if (opt('file')) { const f = path.resolve(opt('file')); entries = Object.entries(readBundle(f).vaults); origin = 'backup ' + path.basename(f); }
  else { entries = liveVaults(); origin = 'dados em ' + DATA; }
  log('Verificando ' + origin + ':');
  let bad = 0, total = 0;
  for (const [vid, text] of entries) { const r = verifyVaultText(text, vid); total += r.count; if (!r.ok) bad++; report(vid, r); }
  if (!entries.length) log('  (nenhum cofre)');
  log(bad ? 'RESULTADO: ' + bad + ' cofre(s) com problema.' : 'RESULTADO: íntegro (' + entries.length + ' cofre(s), ' + total + ' registros, todas as assinaturas válidas).');
  process.exit(bad ? 2 : 0);
}
function restore() {
  const to = opt('to'); if (!to) die('Informe --to DIR (pasta de destino).');
  const file = opt('file') ? path.resolve(opt('file')) : (listBackups()[0] || {}).full;
  if (!file) die('Nenhum backup encontrado em ' + OUT);
  const b = readBundle(file), entries = Object.entries(b.vaults);
  log('Restaurando ' + path.basename(file) + ' (criado em ' + b.created + ') para ' + path.resolve(to));
  for (const [vid, text] of entries) { const r = verifyVaultText(text, vid); if (!r.ok) { report(vid, r); die('Restauração abortada: o backup contém cofre com problema de integridade.', 2); } }
  const dest = path.resolve(to); fs.mkdirSync(dest, { recursive: true, mode: 0o700 });
  for (const [vid] of entries) if (fs.existsSync(path.join(dest, vid + '.json')) && !flag('force')) die('Já existe ' + vid.slice(0, 12) + '….json em ' + dest + '. Use --force para sobrescrever (pare o servidor antes).');
  for (const [vid, text] of entries) { const f = path.join(dest, vid + '.json'); fs.writeFileSync(f + '.tmp', text, { mode: 0o600 }); fs.renameSync(f + '.tmp', f); }
  log('Restaurado: ' + entries.length + ' cofre(s). Reinicie o servidor para carregá-los.');
}
function prune() {
  const files = listBackups(), keep = new Set(), seen = { d: new Set(), w: new Set(), m: new Set() };
  const wk = dt => { const d = new Date(Date.UTC(dt.getUTCFullYear(), dt.getUTCMonth(), dt.getUTCDate())); d.setUTCDate(d.getUTCDate() + 4 - (d.getUTCDay() || 7)); const y0 = new Date(Date.UTC(d.getUTCFullYear(), 0, 1)); return d.getUTCFullYear() + '-W' + Math.ceil(((d - y0) / 864e5 + 1) / 7); };
  for (const f of files) {                                    // do mais novo para o mais antigo
    const keys = { d: f.date.toISOString().slice(0, 10), w: wk(f.date), m: f.date.toISOString().slice(0, 7) };
    for (const c of ['d', 'w', 'm']) if (!seen[c].has(keys[c]) && seen[c].size < KEEP[c]) { seen[c].add(keys[c]); keep.add(f.file); }
  }
  const drop = files.filter(f => !keep.has(f.file));
  for (const f of drop) { if (!flag('dry-run')) { fs.unlinkSync(f.full); try { fs.unlinkSync(f.full + '.sha256'); } catch (e) { /* sem sidecar */ } } }
  log((flag('dry-run') ? '[simulação] ' : '') + 'Retenção: mantidos ' + keep.size + ', removidos ' + drop.length + (drop.length ? ' (' + drop.map(f => f.file).join(', ') + ')' : '') + '.');
}
function list() {
  const l = listBackups(); if (!l.length) return log('Nenhum backup em ' + OUT);
  l.forEach(f => log(f.date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC  ' + (f.size / 1024).toFixed(1).padStart(8) + ' KiB  ' + f.file));
}

({ snapshot, verify, restore, prune, list }[cmd] || (() => die('Uso: node tools/backup.js <snapshot|verify|restore|prune|list> [opções]\nVeja o cabeçalho deste arquivo ou o README.')))();
