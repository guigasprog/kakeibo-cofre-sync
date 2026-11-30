
'use strict';
// Testes dos analisadores de extrato (OFX/CSV): datas, números, cabeçalhos, codificação.
const assert = require('assert');
const pad = n => String(n).padStart(2, '0');

/* ---- leitura de extratos: tudo puro (sem DOM), testado em test/import.test.js ---- */
const norm = s => String(s ?? '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
const normDesc = s => norm(s).replace(/[0-9]+/g, ' ').replace(/[^a-z ]/g, ' ').replace(/\s+/g, ' ').trim();
function decodeBuf(buf) {                                     // bancos brasileiros ainda exportam em Windows-1252
  try { return new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch (e) { return new TextDecoder('windows-1252').decode(buf); }
}
function parseDate(s) {
  s = String(s || '').trim(); let y, mo, d, m;
  if ((m = s.match(/^(\d{4})-(\d{1,2})-(\d{1,2})/))) { y = +m[1]; mo = +m[2]; d = +m[3]; }
  else if ((m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{0,6})(\D.*)?$/))) { y = +m[1]; mo = +m[2]; d = +m[3]; }
  else if ((m = s.match(/^(\d{1,2})[\/.\-](\d{1,2})[\/.\-](\d{2,4})/))) { d = +m[1]; mo = +m[2]; y = +m[3]; if (y < 100) y += 2000; }
  else return null;
  const dt = new Date(y, mo - 1, d);
  if (dt.getFullYear() !== y || dt.getMonth() !== mo - 1 || dt.getDate() !== d) return null;
  return y + '-' + pad(mo) + '-' + pad(d);
}
function parseNum(s, pt) {                                    // "R$ -1.234,56" · "(123,45)" · "1,234.56" · "12.50-"
  s = String(s ?? '').trim(); if (!s) return NaN;
  let neg = false;
  if (/^\(.*\)$/.test(s)) { neg = true; s = s.slice(1, -1); }
  s = s.replace(/[R$\s\u00a0]/g, '');
  if (s.endsWith('-')) { neg = true; s = s.slice(0, -1); }
  if (s.startsWith('-')) { neg = true; s = s.slice(1); } else if (s.startsWith('+')) s = s.slice(1);
  const lc = s.lastIndexOf(','), ld = s.lastIndexOf('.');
  if (lc >= 0 && ld >= 0) s = lc > ld ? s.replace(/\./g, '').replace(',', '.') : s.replace(/,/g, '');
  else if (lc >= 0) s = s.replace(/\./g, '').replace(',', '.');
  else if (ld >= 0 && ((s.match(/\./g) || []).length > 1 || (pt && /^\d{1,3}\.\d{3}$/.test(s)))) s = s.replace(/\./g, '');
  if (!/^\d*\.?\d+$/.test(s)) return NaN;
  const v = Number(s); return neg ? -v : v;
}
function parseCSV(text) {
  text = text.replace(/^\uFEFF/, '');
  const first = text.split(/\r?\n/).find(l => l.trim()) || '';
  const cnt = { ';': (first.match(/;/g) || []).length, ',': (first.match(/,/g) || []).length, '\t': (first.match(/\t/g) || []).length };
  const delim = Object.entries(cnt).sort((a, b) => b[1] - a[1])[0][0];
  const rows = []; let row = [], cur = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
    else if (c === '"') q = true;
    else if (c === delim) { row.push(cur); cur = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cur); cur = ''; if (row.some(x => x.trim())) rows.push(row); row = []; }
    else cur += c;
  }
  row.push(cur); if (row.some(x => x.trim())) rows.push(row);
  return { rows, delim };
}
function detectHeader(rows) {                                 // acha a linha de cabeçalho (bancos põem texto antes) e as colunas
  const re = { date: /^(data|date|dt|dia)\b/, desc: /(descri|histori|memo|lancamento|estabelec|title|titulo|nome|detalhe|favorecido)/, amt: /^(valor|amount|value|quantia|total)\b/, debit: /(debito|saida|saque)/, credit: /(credito|entrada|deposito)/ };
  for (let i = 0; i < Math.min(rows.length, 20); i++) {
    const h = rows[i].map(norm), f = r => h.findIndex(x => r.test(x));
    const date = f(re.date), amt = f(re.amt), debit = f(re.debit), credit = f(re.credit);
    if (date >= 0 && (amt >= 0 || debit >= 0 || credit >= 0)) return { hi: i, map: { date, desc: f(re.desc), amt, debit, credit } };
  }
  return { hi: 0, map: { date: -1, desc: -1, amt: -1, debit: -1, credit: -1 } };
}
function csvToRows(table, hi, map, invert, pt) {
  const out = []; let skipped = 0;
  for (const r of table.slice(hi + 1)) {
    const date = map.date >= 0 ? parseDate(r[map.date]) : null; let amount = NaN;
    if (map.amt >= 0) amount = parseNum(r[map.amt], pt);
    else if (map.debit >= 0 || map.credit >= 0) {
      const d = map.debit >= 0 ? parseNum(r[map.debit], pt) : NaN, c = map.credit >= 0 ? parseNum(r[map.credit], pt) : NaN;
      amount = (isNaN(c) ? 0 : Math.abs(c)) - (isNaN(d) ? 0 : Math.abs(d)); if (isNaN(d) && isNaN(c)) amount = NaN;
    }
    if (!date || isNaN(amount) || amount === 0) { skipped++; continue; }
    if (invert) amount = -amount;
    out.push({ date, amount: Math.round(amount * 100) / 100, desc: (map.desc >= 0 ? String(r[map.desc] || '') : '').replace(/\s+/g, ' ').trim() || 'Sem descrição', ref: '' });
  }
  return { rows: out, skipped };
}
function parseOFX(text) {
  const out = []; let skipped = 0;
  for (const b of text.split(/<STMTTRN>/i).slice(1)) {
    const g = tag => { const m = b.match(new RegExp('<' + tag + '>\\s*([^<\\r\\n]*)', 'i')); return m ? m[1].trim() : ''; };
    const date = parseDate(g('DTPOSTED')), amount = parseNum(g('TRNAMT'), false);
    if (!date || isNaN(amount) || amount === 0) { skipped++; continue; }
    const name = g('NAME'), memo = g('MEMO'), desc = (name && memo && norm(name) !== norm(memo) ? name + ' - ' + memo : (name || memo)).replace(/\s+/g, ' ').trim();
    out.push({ date, amount: Math.round(amount * 100) / 100, desc: desc || 'Sem descrição', ref: g('FITID') });
  }
  return { rows: out, skipped };
}
const DICT = [   // do mais específico ao mais genérico: a primeira regra que bater vence
  ['Assinaturas', /netflix|spotify|disney|prime video|youtube|google one|icloud|deezer|hbo|apple\.com|globoplay/],
  ['Compras', /amazon|mercado ?livre|magalu|magazine|shopee|shein|americanas|casas bahia|aliexpress/],
  ['Mercado', /supermerc|mercado|atacad|carrefour|assai|pao de acucar|hortifruti|sacolao|acougue|hiper/],
  ['Restaurantes', /restaur|lanch|pizza|burger|ifood|padaria|cafe|cafeteria|sorvet|mcdonald|subway|churrasc|sushi|bar e|boteco/],
  ['Transporte', /uber|99 ?app|99pop|posto|combust|shell|ipiranga|estacion|pedagio|sem parar|conectcar|taxi|onibus/],
  ['Moradia', /alugue|condomin|energia|enel|cpfl|energisa|sabesp|saneamento|iptu|internet/]
];

let n = 0; const ok = m => console.log('  ok ' + (++n) + ' - ' + m);

// ---- números
const nums = [['1.234,56', 1234.56], ['R$ -1.234,56', -1234.56], ['(123,45)', -123.45], ['-12,30', -12.3], ['1,234.56', 1234.56], ['12.50-', -12.5], ['+7,00', 7], ['1.234.567,89', 1234567.89], ['1.234.567', 1234567], ['0,99', 0.99], ['  45 ', 45], ['R$\u00a0 99,90', 99.9]];
for (const [i, o] of nums) assert.strictEqual(parseNum(i, true), o, i);
assert.strictEqual(parseNum('1.234', true), 1234); assert.strictEqual(parseNum('1.234', false), 1.234); assert.strictEqual(parseNum('-1234.50', false), -1234.5);
for (const bad of ['', 'abc', '12,34,56', '--5', 'R$']) assert.ok(isNaN(parseNum(bad, true)), 'deveria ser NaN: ' + bad);
ok('parseNum: formatos BR/EN, parênteses, sinal no fim, milhar ambíguo conforme o idioma do arquivo, lixo → NaN');

// ---- datas
const dates = [['26/11/2026', '2026-11-26'], ['26/11/26', '2026-11-26'], ['2026-11-26', '2026-11-26'], ['2026-11-26T10:00:00', '2026-11-26'], ['26-11-2026', '2026-11-26'], ['26.11.2026', '2026-11-26'], ['20261126', '2026-11-26'], ['20261126120000[-3:BRT]', '2026-11-26'], ['20261126120000', '2026-11-26'], ['1/2/2026', '2026-02-01']];
for (const [i, o] of dates) assert.strictEqual(parseDate(i), o, i);
for (const bad of ['31/02/2026', '2026-13-01', 'ontem', '', null, '99/99/9999']) assert.strictEqual(parseDate(bad), null, String(bad));
ok('parseDate: dd/mm/aaaa, dd/mm/aa, ISO, OFX com fuso; datas impossíveis → null');

// ---- CSV com prefácio, ';' e formato brasileiro
const csvBR = 'Extrato Conta Corrente\nAgência: 1234 Conta: 56789-0\n\nData;Histórico;Documento;Valor;Saldo\n26/11/2026;"COMPRA SUPERMERCADO; FILIAL 2";123;-1.234,56;5.000,00\n25/11/2026;PIX RECEBIDO JOAO;0;500,00;6.234,56\n24/11/2026;Linha sem valor;0;;\ninválida;X;0;10,00;0\n';
let c = parseCSV(csvBR); assert.strictEqual(c.delim, ';');
let d = detectHeader(c.rows); assert.strictEqual(d.hi, 2); assert.deepStrictEqual(d.map, { date: 0, desc: 1, amt: 3, debit: -1, credit: -1 });
let r = csvToRows(c.rows, d.hi, d.map, false, true);
assert.deepStrictEqual(r.rows.map(x => [x.date, x.amount, x.desc]), [['2026-11-26', -1234.56, 'COMPRA SUPERMERCADO; FILIAL 2'], ['2026-11-25', 500, 'PIX RECEBIDO JOAO']]); assert.strictEqual(r.skipped, 2);
ok('CSV brasileiro: prefácio do banco, ";" , campo com ";" entre aspas, valores com milhar, linhas inválidas contadas');

// ---- CSV internacional com aspas e vírgulas, ISO
const csvEN = '\uFEFFdate,title,amount\n2026-11-20,"Uber *Trip, SP",23.90\n2026-11-21,"He said ""hi""",-5.00\n';
c = parseCSV(csvEN); d = detectHeader(c.rows); assert.strictEqual(c.delim, ','); r = csvToRows(c.rows, d.hi, d.map, true, false);
assert.deepStrictEqual(r.rows.map(x => [x.amount, x.desc]), [[-23.9, 'Uber *Trip, SP'], [5, 'He said "hi"']]);
ok('CSV internacional: BOM, vírgulas e aspas escapadas dentro de campos, inversão de sinal (fatura de cartão)');

// ---- débito/crédito em colunas separadas
const csvDC = 'Data;Descrição;Débito;Crédito\n01/11/2026;Aluguel;1.800,00;\n05/11/2026;Salário;;6.500,00\n';
c = parseCSV(csvDC); d = detectHeader(c.rows); r = csvToRows(c.rows, d.hi, d.map, false, true);
assert.deepStrictEqual(r.rows.map(x => x.amount), [-1800, 6500]); ok('colunas Débito/Crédito separadas viram valores com sinal');

// ---- OFX (SGML sem tags de fechamento) + codificação
const ofx = 'OFXHEADER:100\nDATA:OFXSGML\nENCODING:USASCII\n\n<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><BANKTRANLIST>\n<STMTTRN>\n<TRNTYPE>DEBIT\n<DTPOSTED>20261126120000[-3:BRT]\n<TRNAMT>-45.90\n<FITID>2026112601\n<MEMO>PADARIA S\u00c3O JO\u00c3O\n</STMTTRN>\n<STMTTRN>\n<TRNTYPE>CREDIT\n<DTPOSTED>20261125\n<TRNAMT>1500,00\n<FITID>2026112502\n<NAME>TED RECEBIDA\n<MEMO>TED RECEBIDA\n</STMTTRN>\n<STMTTRN>\n<DTPOSTED>quebrado\n<TRNAMT>1.00\n</STMTTRN>\n</BANKTRANLIST>';
let o = parseOFX(ofx);
assert.deepStrictEqual(o.rows.map(x => [x.date, x.amount, x.ref, x.desc]), [['2026-11-26', -45.9, '2026112601', 'PADARIA SÃO JOÃO'], ['2026-11-25', 1500, '2026112502', 'TED RECEBIDA']]); assert.strictEqual(o.skipped, 1);
ok('OFX: datas com fuso, FITID, NAME/MEMO sem repetir, vírgula decimal tolerada, transação quebrada ignorada');
const latin1 = Buffer.from('PADARIA S\u00c3O JO\u00c3O \u00e7 \u00e9', 'latin1'); assert.strictEqual(decodeBuf(latin1), 'PADARIA SÃO JOÃO ç é');
assert.strictEqual(decodeBuf(Buffer.from('ação', 'utf8')), 'ação'); ok('decodeBuf: UTF-8 e Windows-1252 (acentos preservados)');

// ---- normalização para aprender categorias
assert.strictEqual(normDesc('COMPRA Supermercado Bom-Preço 1234 SP'), 'compra supermercado bom preco sp'); assert.strictEqual(norm('Açougue'), 'acougue'); ok('normDesc remove acentos, números e pontuação');
const hit = s => (DICT.find(([, re]) => re.test(norm(s))) || [])[0];
const cases = { 'UBER *TRIP': 'Transporte', 'NETFLIX.COM': 'Assinaturas', 'Supermercado Dia': 'Mercado', 'IFOOD *RESTAURANTE': 'Restaurantes', 'POSTO SHELL BR': 'Transporte', 'Mercado Livre': 'Compras', 'AMAZON PRIME VIDEO': 'Assinaturas', 'Amazon Marketplace': 'Compras', 'Condomínio Ed. Sol': 'Moradia', 'ENERGISA SUL': 'Moradia' };
for (const [k, v] of Object.entries(cases)) assert.strictEqual(hit(k), v, k); assert.strictEqual(hit('TRANSFERENCIA XPTO'), undefined); ok('dicionário sugere grupos comuns e não chuta o que não conhece');

console.log('\nTodos os ' + n + ' testes de importação passaram.');
