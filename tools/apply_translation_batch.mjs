import fs from 'node:fs';
import path from 'node:path';
import { splitRawLine, reconstructLine } from './build_patch.mjs';

const [sourcePath, outputPath] = process.argv.slice(2);
if (!sourcePath || !outputPath) {
  throw new Error('Uso: node apply_translation_batch.mjs <sorgente.json> <destinazione.json>');
}

const source = JSON.parse(fs.readFileSync(sourcePath, 'utf8'));
const current = fs.existsSync(outputPath)
  ? JSON.parse(fs.readFileSync(outputPath, 'utf8'))
  : structuredClone(source);
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const updates = input.translations;
if (!Array.isArray(updates)) throw new Error('Input atteso: {"translations":[{"idx":numero,"it":testo}]}');

function assertSameIndexSequence(a, b, label) {
  if (a.length !== b.length) throw new Error(`${label}: numero di idx diverso`);
  for (let i = 0; i < a.length; i++) {
    if (a[i].idx !== b[i].idx) throw new Error(`${label}: idx fuori ordine alla posizione ${i}`);
  }
}

function tokens(text) {
  return [...text.matchAll(/<C[0-9A-F]{2}>/g)].map((match) => match[0]);
}

function restoreTokens(text) {
  return text.replace(/<C([0-9A-F]{2})>/g, (_, hex) => String.fromCharCode(Number.parseInt(hex, 16)));
}

function reconstruct(entry, text) {
  const lead = entry.en_lead_hex ? Buffer.from(entry.en_lead_hex, 'hex').toString('utf16le') : '';
  const trail = entry.en_trail_hex ? Buffer.from(entry.en_trail_hex, 'hex').toString('utf16le') : '';
  const body = restoreTokens(text);
  return entry.style === 'dialogue'
    ? `${lead}【${entry.speaker_en || ''}】「${body}」${trail}`
    : `${lead}${body}${trail}`;
}

function newlineCount(text) {
  return (text.match(/\n/g) || []).length;
}

assertSameIndexSequence(source.entries, current.entries, 'Integrità capitolo');
const sourceByIdx = new Map(source.entries.map((entry) => [entry.idx, entry]));
const targetByIdx = new Map(current.entries.map((entry) => [entry.idx, entry]));
const seenUpdates = new Set();
for (const item of updates) {
  if (!Number.isInteger(item.idx) || typeof item.it !== 'string') throw new Error('Ogni traduzione richiede idx intero e it stringa');
  if (seenUpdates.has(item.idx)) throw new Error(`idx duplicato nel lotto: ${item.idx}`);
  seenUpdates.add(item.idx);
  const original = sourceByIdx.get(item.idx);
  const target = targetByIdx.get(item.idx);
  if (!original || !target) throw new Error(`idx assente: ${item.idx}`);
  if (!item.it.trim()) throw new Error(`Traduzione vuota non intenzionale: ${item.idx}`);
  if (JSON.stringify(tokens(original.en)) !== JSON.stringify(tokens(item.it))) throw new Error(`Token <CXX> diversi: ${item.idx}`);
  if (newlineCount(original.en) !== newlineCount(item.it)) throw new Error(`Interruzioni di riga diverse: ${item.idx}`);
  target.it = item.it;
}

let englishDelta = 0;
let jpSavings = 0;
for (const original of source.entries) {
  const target = targetByIdx.get(original.idx);
  const oldRaw = original.en_raw ?? reconstruct(original, original.en);
  const newRaw = target.it === undefined ? oldRaw : reconstruct({...original, speaker_en: target.speaker_it ?? original.speaker_en}, target.it);
  englishDelta += newRaw.length - oldRaw.length;
  if (typeof original.jp_raw === 'string') {
    const minLength = original.jp_raw.endsWith('\x01') ? 1 : 0;
    jpSavings += Math.max(0, original.jp_raw.length - minLength);
  }
}
for (let i = 0; i < (source.orphans || []).length; i++) {
  const src = source.orphans[i], dst = current.orphans[i];
  if (dst.it === undefined) continue;
  const parts = splitRawLine(src.text);
  englishDelta += reconstructLine(parts, dst.it, dst.speaker_it ?? parts.speaker_en).length - src.text.length;
}
const charCount = source.meta.char_count;
const minimumPoolChars = charCount + englishDelta - jpSavings;
if (minimumPoolChars > charCount) throw new Error(`Pool non rientra neppure dopo la compattazione JP: ${minimumPoolChars} > ${charCount}`);
if (minimumPoolChars < 0) throw new Error('Stima pool non valida');

const outDir = path.dirname(outputPath);
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(outputPath, `${JSON.stringify(current, null, 2)}\n`, 'utf8');
console.log(JSON.stringify({
  capitolo: source.meta.chapter_num,
  idx_capitolo: source.entries.length,
  traduzioni_nel_lotto: updates.length,
  traduzioni_totali: current.entries.filter((entry) => typeof entry.it === 'string').length,
  controllo_tag: 'superato',
  controllo_a_capo: 'superato',
  spazio_dopo_compattazione_jp: `${minimumPoolChars}/${charCount}`,
}, null, 2));
