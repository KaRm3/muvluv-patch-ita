import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = process.cwd();
const RAW_DRC = path.join(ROOT, 'raw', 'muvluv16.rio.drcruo1');
const EXT_DIR = path.join(ROOT, 'extracted', 'chapters');
const TRANS_DIR = path.join(ROOT, 'translated', 'chapters');
const MANIFEST_PATH = path.join(ROOT, 'extracted', 'manifest.json');
const EXT_UI_PATH = path.join(ROOT, 'extracted', 'choices_ui.json');
const TRANS_UI_PATH = path.join(ROOT, 'translated', 'choices_ui.json');
const OUT_DRC = path.join(ROOT, 'translated', 'muvluv16.rio.drcruo1');
const RIO_KEY = 0x7e6b8ce2;
const MASK32 = 0xffffffff;
const RE_CTRL_TOKEN = /<C([0-9A-F]{2})>/g;

const readJson = (p) => JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, ''));
const countNewlines = (s) => (s.match(/\n/g) || []).length;
const ctrlTokens = (s) => [...s.matchAll(RE_CTRL_TOKEN)].map((m) => m[1]);

function readEncrypted(fd, pos, encLength) {
  const enc = Buffer.alloc(encLength);
  const bytesRead = fs.readSync(fd, enc, 0, encLength, pos);
  if (bytesRead !== encLength) throw new Error(`Lettura blocco incompleta @ ${pos}`);
  const u0 = enc.readUInt32LE(0);
  const u1 = enc.readUInt32LE(4);
  const size1 = (~(u0 ^ 0xc92e568b)) >>> 0;
  const size2 = (u1 ^ 0xc92e568f) >>> 3;
  const low3 = (u1 ^ 0xc92e568f) & 7;
  if (size1 !== size2 || size1 === 0 || size1 > 32_000_000) throw new Error(`Header cifrato non valido @ ${pos}`);
  const nFull = Math.floor(size1 / 0x20);
  const rem = size1 % 0x20;
  const needed = 8 + nFull * 0x22 + rem;
  if (needed !== encLength) throw new Error(`Lunghezza cifrata inattesa @ ${pos}: ${needed} != ${encLength}`);

  const plain = Buffer.alloc(size1);
  let cur = 8;
  let dst = 0;
  let key = RIO_KEY >>> 0;
  while (dst < size1) {
    const portion = Math.min(0x20, size1 - dst);
    let checksum = 0;
    for (let i = 0; i < portion; i++) {
      const b = enc[cur + i] ^ (key & 0xff);
      plain[dst++] = b;
      checksum = (checksum + b * (portion - i)) & 0xffff;
      const bit = (key >>> 15) & 1;
      key = (~(bit + key * 2 + 0xa3b376c9)) >>> 0;
    }
    cur += portion;
    if (portion < 0x20) break;
    if (enc.readUInt16LE(cur) !== checksum) throw new Error(`Checksum cifrato non valido @ ${pos}`);
    cur += 2;
  }
  return { plain, low3 };
}

function writeEncrypted(plain, low3) {
  const size = plain.length;
  const u0 = (((~size) >>> 0) ^ 0xc92e568b) >>> 0;
  const u1 = ((((size << 3) | (low3 & 7)) >>> 0) ^ 0xc92e568f) >>> 0;
  const nFull = Math.floor(size / 0x20);
  const rem = size % 0x20;
  const out = Buffer.alloc(8 + nFull * 0x22 + rem);
  out.writeUInt32LE(u0, 0);
  out.writeUInt32LE(u1, 4);
  let src = 0;
  let dst = 8;
  let key = RIO_KEY >>> 0;
  while (src < size) {
    const portion = Math.min(0x20, size - src);
    let checksum = 0;
    for (let i = 0; i < portion; i++) {
      const b = plain[src + i];
      checksum = (checksum + b * (portion - i)) & 0xffff;
      out[dst++] = b ^ (key & 0xff);
      const bit = (key >>> 15) & 1;
      key = (~(bit + key * 2 + 0xa3b376c9)) >>> 0;
    }
    if (portion === 0x20) {
      out.writeUInt16LE(checksum, dst);
      dst += 2;
    }
    src += portion;
  }
  return out;
}

function parsePool(plain, poolStart, charCount) {
  const pool = plain.subarray(poolStart, poolStart + charCount * 2);
  const ordered = [];
  let pos = pool.length >= 2 && pool.readUInt16LE(0) === 0 ? 2 : 0;
  while (pos < pool.length) {
    let end = pos;
    while (end + 2 <= pool.length && pool.readUInt16LE(end) !== 0) end += 2;
    if (end > pos) {
      ordered.push({ off: pos / 2, text: pool.subarray(pos, end).toString('utf16le') });
    }
    pos = end + 2;
  }
  return ordered;
}

function buildPool(ordered, texts) {
  const parts = [Buffer.from([0, 0])];
  for (const item of ordered) {
    parts.push(Buffer.from(texts.get(item.off), 'utf16le'), Buffer.from([0, 0]));
  }
  return Buffer.concat(parts);
}

function reconstructLine(entry, body, speaker = entry.speaker_en) {
  const lead = entry.en_lead_hex ? Buffer.from(entry.en_lead_hex, 'hex').toString('utf16le') : '';
  const trail = entry.en_trail_hex ? Buffer.from(entry.en_trail_hex, 'hex').toString('utf16le') : '';
  const normalized = body.replace(RE_CTRL_TOKEN, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
  if (entry.style === 'dialogue') return `${lead}【${speaker}】「${normalized}」${trail}`;
  return `${lead}${normalized}${trail}`;
}

function splitRawLine(raw) {
  const lead = /^[\x00-\x1f]*/.exec(raw)[0];
  const trail = /[\x00-\x1f]*$/.exec(raw)[0];
  const mid = raw.slice(lead.length, raw.length - trail.length);
  const match = /^【([^】]+)】「([\s\S]*)」$/.exec(mid);
  const body = match ? match[2] : mid;
  return {style: match ? 'dialogue' : 'narration', speaker_en: match ? match[1] : '',
    en: body.replace(/[\x00-\x09\x0b-\x1f]/g, c => `<C${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}>`),
    en_lead_hex: Buffer.from(lead, 'utf16le').toString('hex'), en_trail_hex: Buffer.from(trail, 'utf16le').toString('hex')};
}

function orphanText(source, target) {
  if (target.it === undefined) return source.text;
  const parts = splitRawLine(source.text);
  return reconstructLine(parts, target.it, target.speaker_it ?? parts.speaker_en);
}

function findPoolReferences(plain, meta) {
  const offsets = new Set(parsePool(plain, meta.pool_start, meta.char_count).map(s => s.off));
  const references = new Map();
  // Due forme serializzate: dialogo ordinario e dialogo con piu parlanti.
  // Non cercare semplici valori numerici: bc_hit puo essere una coincidenza.
  for (let p = 0; p + 30 <= meta.pool_start - 4; p++) {
    if (plain[p] !== 1 || plain[p + 1] !== 0 || ![0, 1].includes(plain[p + 2]) || plain[p + 3] !== 0 || plain[p + 4] !== 2) continue;
    const jp = plain.readUInt32LE(p + 6), en = plain.readUInt32LE(p + 18);
    if ((!jp && !en) || (jp && !offsets.has(jp)) || (en && !offsets.has(en))) continue;
    if (plain.readBigUInt64LE(p + 10) !== 0n || plain.readBigUInt64LE(p + 22) !== 0n) continue;
    if (jp) references.set(p + 6, jp);
    if (en) references.set(p + 18, en);
  }
  return references;
}

function verifyMfcRecord(plain, record, filename, expectedText = record.text) {
  const off = record.off;
  if (plain[off] !== 0xff || plain[off + 1] !== 0xfe || plain[off + 2] !== 0xff) {
    throw new Error(`[${filename}] Marcatore MFC non valido @ ${off}`);
  }
  let charLen;
  let textStart;
  if (plain[off + 3] < 0xff) {
    charLen = plain[off + 3];
    textStart = off + 4;
  } else {
    charLen = plain.readUInt16LE(off + 4);
    textStart = off + 6;
  }
  const end = textStart + charLen * 2;
  if (charLen !== record.len_chars || end !== record.end || end > plain.length) {
    throw new Error(`[${filename}] Dimensione MFC incoerente @ ${off}`);
  }
  const current = plain.subarray(textStart, end).toString('utf16le');
  if (current !== expectedText) throw new Error(`[${filename}] Testo MFC diverso @ ${off}`);
  return { textStart, charLen };
}

function padMfcText(text, charLen) {
  const missing = charLen - text.length;
  if (missing < 0) throw new Error(`Testo MFC oltre il limite: ${text.length}/${charLen}`);
  if (!missing) return text;
  if (text.endsWith('\r\n')) return `${text.slice(0, -2)}${' '.repeat(missing)}\r\n`;
  if (text.endsWith('\n')) return `${text.slice(0, -1)}${' '.repeat(missing)}\n`;
  return `${text}${' '.repeat(missing)}`;
}

function patchMfcStrings(plain, sourceItems, translatedItems, filename) {
  if (sourceItems.length !== translatedItems.length) throw new Error(`[${filename}] Numero di stringhe MFC diverso`);
  let translatedCount = 0;
  for (let i = 0; i < sourceItems.length; i++) {
    const source = sourceItems[i];
    const translated = translatedItems[i];
    if (source.off !== translated.off || source.end !== translated.end || source.text !== translated.text) {
      throw new Error(`[${filename}] Sequenza MFC diversa alla voce ${i}`);
    }
    const { textStart, charLen } = verifyMfcRecord(plain, source, filename);
    if (translated.it === undefined || translated.it === null) continue;
    if (typeof translated.it !== 'string' || !translated.it.trim()) {
      throw new Error(`[${filename}] Traduzione MFC vuota alla voce ${i}`);
    }
    const padded = padMfcText(translated.it, charLen);
    const encoded = Buffer.from(padded, 'utf16le');
    if (encoded.length !== charLen * 2) throw new Error(`[${filename}] Dimensione UTF-16 MFC errata alla voce ${i}`);
    encoded.copy(plain, textStart);
    translatedCount++;
  }
  return translatedCount;
}

function verifyMfcStrings(plain, sourceItems, translatedItems, filename) {
  for (let i = 0; i < sourceItems.length; i++) {
    const source = sourceItems[i];
    const translated = translatedItems[i];
    if (source.off !== translated.off || source.end !== translated.end || source.text !== translated.text) {
      throw new Error(`[${filename}] Sequenza MFC diversa alla voce ${i}`);
    }
    const expected = translated.it === undefined ? source.text : padMfcText(translated.it, source.len_chars);
    verifyMfcRecord(plain, source, filename, expected);
  }
}

function readPoolString(plain, poolStart, charOffset, filename) {
  const start = poolStart + charOffset * 2;
  if (start < poolStart || start + 2 > plain.length) throw new Error(`[${filename}] Offset pool fuori limite`);
  let end = start;
  while (end + 2 <= plain.length && plain.readUInt16LE(end) !== 0) end += 2;
  if (end + 2 > plain.length) throw new Error(`[${filename}] Stringa pool senza terminatore`);
  return plain.subarray(start, end).toString('utf16le');
}

function verifyRepackedChapter(plain, meta, ext, trans, result, filename) {
  const transByIdx = new Map(trans.entries.map((entry) => [entry.idx, entry]));
  for (const entry of ext.entries) {
    if (!entry.en.trim()) continue;
    const pointer = plain.readUInt32LE(entry.en_ptr_pos);
    const actual = readPoolString(plain, meta.pool_start, pointer, filename);
    const target = transByIdx.get(entry.idx);
    const expected = reconstructLine(entry, target.it, target.speaker_it ?? entry.speaker_en);
    if (actual !== expected) throw new Error(`[${filename} #${entry.idx}] Verifica del puntatore al testo fallita`);
  }
  for (let i = 0; i < (ext.orphans || []).length; i++) {
    const orphan = ext.orphans[i];
    const mapped = result.oldToNew.get(orphan.char_off);
    if (mapped === undefined) throw new Error(`[${filename}] Orfano non trovato nel pool`);
    if (readPoolString(plain, meta.pool_start, mapped, filename) !== orphanText(orphan, trans.orphans[i])) {
      throw new Error(`[${filename}] Testo orfano alterato`);
    }
  }
  for (const [pos, oldOffset] of result.references) {
    const pointer = plain.readUInt32LE(pos);
    if (pointer !== result.oldToNew.get(oldOffset) || readPoolString(plain, meta.pool_start, pointer, filename) !== result.newTexts.get(oldOffset)) {
      throw new Error(`[${filename}] Verifica del riferimento al pool fallita @ ${pos}`);
    }
  }
  verifyMfcStrings(plain, ext.mfc_translatable || [], trans.mfc_translatable || [], filename);
}

function validateChapterData(ext, trans, filename) {
  const entries = ext.entries;
  const translatedEntries = trans.entries;
  if (entries.length !== translatedEntries.length) throw new Error(`[${filename}] Numero di battute diverso`);
  let translatedCount = 0;
  for (let i = 0; i < entries.length; i++) {
    const source = entries[i];
    const target = translatedEntries[i];
    if (source.idx !== target.idx || source.idx !== i) throw new Error(`[${filename}] Sequenza idx diversa alla posizione ${i}`);
    if (!source.en.trim()) {
      if (target.it !== undefined && target.it.trim()) throw new Error(`[${filename} #${i}] Testo aggiunto a una riga di controllo vuota`);
      continue;
    }
    if (typeof target.it !== 'string' || !target.it.trim()) throw new Error(`[${filename} #${i}] Traduzione mancante`);
    if (target.speaker_it !== undefined && (typeof target.speaker_it !== 'string' || !target.speaker_it.trim() || /[\x00-\x1f【】「」]/.test(target.speaker_it))) throw new Error(`[${filename} #${i}] Etichetta del parlante non valida`);
    const enTokens = ctrlTokens(source.en);
    const itTokens = ctrlTokens(target.it);
    if (JSON.stringify(enTokens) !== JSON.stringify(itTokens)) throw new Error(`[${filename} #${i}] Token <CXX> diversi`);
    if (countNewlines(source.en) !== countNewlines(target.it)) throw new Error(`[${filename} #${i}] Ritorni a capo diversi`);
    translatedCount++;
  }
  if ((ext.orphans || []).length !== (trans.orphans || []).length) throw new Error(`[${filename}] Numero di stringhe extra diverso`);
  for (let i = 0; i < (ext.orphans || []).length; i++) {
    const src = ext.orphans[i], dst = trans.orphans[i];
    if (src.char_off !== dst.char_off || src.bc_hit !== dst.bc_hit || src.text !== dst.text) throw new Error(`[${filename}] Metadati delle stringhe extra alterati #${i}`);
    if (dst.it !== undefined) {
      const parts = splitRawLine(src.text);
      if (typeof dst.it !== 'string' || !dst.it.trim() || /[\x00【】「」]/.test(dst.it)) throw new Error(`[${filename}] Traduzione extra non valida #${i}`);
      if (JSON.stringify(ctrlTokens(parts.en)) !== JSON.stringify(ctrlTokens(dst.it)) || countNewlines(parts.en) !== countNewlines(dst.it)) throw new Error(`[${filename}] Controlli delle stringhe extra diversi #${i}`);
      if (dst.speaker_it !== undefined && (typeof dst.speaker_it !== 'string' || !dst.speaker_it.trim() || /[\x00-\x1f【】「」]/.test(dst.speaker_it))) throw new Error(`[${filename}] Parlante extra non valido #${i}`);
    }
  }
  const sourceMfc = ext.mfc_translatable || [];
  const targetMfc = trans.mfc_translatable || [];
  if (sourceMfc.length !== targetMfc.length) throw new Error(`[${filename}] Numero di stringhe MFC diverso`);
  for (let i = 0; i < sourceMfc.length; i++) {
    const src = sourceMfc[i];
    const dst = targetMfc[i];
    if (src.off !== dst.off || src.text !== dst.text) throw new Error(`[${filename}] Sequenza MFC diversa alla voce ${i}`);
    if (dst.it !== undefined && (typeof dst.it !== 'string' || !dst.it.trim() || dst.it.length > src.len_chars)) {
      throw new Error(`[${filename}] Traduzione MFC vuota o troppo lunga alla voce ${i}`);
    }
  }
  return translatedCount;
}

function repackChapter(plain, meta, ext, trans, filename) {
  const poolStart = meta.pool_start;
  const charCount = meta.char_count;
  const targetPoolBytes = charCount * 2;
  const ordered = parsePool(plain, poolStart, charCount);
  const newTexts = new Map(ordered.map(({ off, text }) => [off, text]));
  const transByIdx = new Map(trans.entries.map((entry) => [entry.idx, entry]));
  const references = findPoolReferences(plain, meta);

  for (const entry of ext.entries) {
    const target = transByIdx.get(entry.idx);
    const body = target.it;
    if (body === undefined || !body.trim()) continue;
    newTexts.set(entry.en_off, reconstructLine(entry, body, target.speaker_it ?? entry.speaker_en));
  }
  for (let i = 0; i < (ext.orphans || []).length; i++) newTexts.set(ext.orphans[i].char_off, orphanText(ext.orphans[i], trans.orphans[i]));
  for (const entry of ext.entries) {
    if (references.get(entry.jp_ptr_pos) !== entry.jp_off || references.get(entry.en_ptr_pos) !== entry.en_off) throw new Error(`[${filename} #${entry.idx}] Riferimento serializzato non riconosciuto`);
  }
  const referencedOffsets = new Set(references.values());
  for (const orphan of ext.orphans || []) if (!referencedOffsets.has(orphan.char_off)) throw new Error(`[${filename}] Stringa extra senza riferimento verificato`);

  let newPool = buildPool(ordered, newTexts);
  if (newPool.length > targetPoolBytes) {
    for (let i = ext.entries.length - 1; i >= 0 && newPool.length > targetPoolBytes; i--) {
      const entry = ext.entries[i];
      const currentJp = newTexts.get(entry.jp_off);
      const trimmed = currentJp.endsWith('\x01') ? '\x01' : '';
      if (trimmed.length < currentJp.length) {
        newTexts.set(entry.jp_off, trimmed);
        newPool = buildPool(ordered, newTexts);
      }
    }
  }
  if (newPool.length > targetPoolBytes) {
    throw new Error(`[${filename}] Pool troppo grande: ${newPool.length} > ${targetPoolBytes}`);
  }
  newPool = Buffer.concat([newPool, Buffer.alloc(targetPoolBytes - newPool.length)]);

  const oldToNew = new Map();
  let currentCharOff = 1;
  for (const item of ordered) {
    oldToNew.set(item.off, currentCharOff);
    currentCharOff += newTexts.get(item.off).length + 1;
  }

  const patched = Buffer.from(plain);
  for (const entry of ext.entries) {
    const newJpOff = oldToNew.get(entry.jp_off);
    const newEnOff = oldToNew.get(entry.en_off);
    if (newJpOff === undefined || newEnOff === undefined) throw new Error(`[${filename} #${entry.idx}] Puntatore al pool assente`);
    patched.writeUInt32LE(newJpOff, entry.jp_ptr_pos);
    patched.writeUInt32LE(newEnOff, entry.en_ptr_pos);
  }
  for (const [pos, oldOffset] of references) patched.writeUInt32LE(oldToNew.get(oldOffset), pos);
  newPool.copy(patched, poolStart);
  const mfcCount = patchMfcStrings(patched, ext.mfc_translatable || [], trans.mfc_translatable || [], filename);
  const translatedCount = ext.entries.filter((entry) => entry.en.trim()).length;
  const orphanCount = (trans.orphans || []).filter(o => o.it !== undefined).length;
  const speakerCount = trans.entries.filter(e => e.speaker_it !== undefined && e.speaker_it !== e.speaker_en).length;
  return { plain: patched, translatedCount, mfcCount, oldToNew, newTexts, references, orphanCount, speakerCount };
}

function validateUiData(extUi, transUi) {
  if (extUi.ui_blocks.length !== transUi.ui_blocks.length) throw new Error('Numero di blocchi UI diverso');
  for (let b = 0; b < extUi.ui_blocks.length; b++) {
    const source = extUi.ui_blocks[b];
    const target = transUi.ui_blocks[b];
    if (source.wrap_idx !== target.wrap_idx || source.enc_off !== target.enc_off || source.strings.length !== target.strings.length) {
      throw new Error(`Blocco UI disallineato #${b}`);
    }
    for (let i = 0; i < source.strings.length; i++) {
      const src = source.strings[i];
      const dst = target.strings[i];
      if (src.off !== dst.off || src.text !== dst.text) throw new Error(`Stringa UI disallineata ${b}:${i}`);
      if (dst.it !== undefined && (typeof dst.it !== 'string' || !dst.it.trim() || dst.it.length > src.len_chars)) {
        throw new Error(`Traduzione UI vuota o troppo lunga ${b}:${i}`);
      }
    }
  }
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    console.log('Uso: node tools/build_patch.mjs [--chapters prefisso ...]');
    return;
  }
  if (args.length && args[0] !== '--chapters') throw new Error('Argomenti di build non riconosciuti');
  const filters = args.length > 1 ? args.slice(1).map(s => s.toLowerCase()) : null;
  if (!fs.existsSync(RAW_DRC)) throw new Error(`Archivio originale mancante: ${RAW_DRC}`);
  const manifest = readJson(MANIFEST_PATH).filter(meta => !filters || filters.some(f => meta.filename.toLowerCase().includes(f)));
  if (!manifest.length) throw new Error('Nessun capitolo corrisponde al filtro');
  const extUi = readJson(EXT_UI_PATH);
  const transUi = readJson(TRANS_UI_PATH);
  validateUiData(extUi, transUi);

  let expectedLines = 0;
  for (const meta of manifest) {
    const filename = meta.filename;
    const ext = readJson(path.join(EXT_DIR, filename));
    const trans = readJson(path.join(TRANS_DIR, filename));
    expectedLines += validateChapterData(ext, trans, filename);
  }
  const rawStat = fs.statSync(RAW_DRC);
  fs.mkdirSync(path.dirname(OUT_DRC), { recursive: true });
  fs.copyFileSync(RAW_DRC, OUT_DRC);
  const sourceFd = fs.openSync(RAW_DRC, 'r');
  const outFd = fs.openSync(OUT_DRC, 'r+');
  let totalLines = 0;
  let chapterMfc = 0;
  let uiMfc = 0;
  let chaptersPatched = 0;
  let orphanStrings = 0, speakerLabels = 0, poolReferences = 0;
  try {
    for (const meta of manifest) {
      const filename = meta.filename;
      const ext = readJson(path.join(EXT_DIR, filename));
      const trans = readJson(path.join(TRANS_DIR, filename));
      const { plain, low3 } = readEncrypted(sourceFd, meta.enc_off, meta.enc_len);
      const result = repackChapter(plain, meta, ext, trans, filename);
      verifyRepackedChapter(result.plain, meta, ext, trans, result, filename);
      const enc = writeEncrypted(result.plain, low3);
      if (enc.length !== meta.enc_len) throw new Error(`[${filename}] Lunghezza cifrata diversa: ${enc.length} != ${meta.enc_len}`);
      fs.writeSync(outFd, enc, 0, enc.length, meta.enc_off);
      const readBack = readEncrypted(outFd, meta.enc_off, meta.enc_len);
      if (!readBack.plain.equals(result.plain) || readBack.low3 !== low3) throw new Error(`[${filename}] Verifica di ricifratura fallita`);
      totalLines += result.translatedCount;
      chapterMfc += result.mfcCount;
      chaptersPatched++;
      orphanStrings += result.orphanCount;
      speakerLabels += result.speakerCount;
      poolReferences += result.references.size;
      console.log(`  OK ${filename}: ${result.translatedCount} battute, ${result.mfcCount} stringhe MFC`);
    }

    for (let b = 0; b < extUi.ui_blocks.length; b++) {
      const source = extUi.ui_blocks[b];
      const target = transUi.ui_blocks[b];
      const { plain, low3 } = readEncrypted(sourceFd, source.enc_off, source.enc_len);
      const patched = Buffer.from(plain);
      uiMfc += patchMfcStrings(patched, source.strings, target.strings, `UI blocco ${source.wrap_idx}`);
      verifyMfcStrings(patched, source.strings, target.strings, `UI blocco ${source.wrap_idx}`);
      const enc = writeEncrypted(patched, low3);
      if (enc.length !== source.enc_len) throw new Error(`[UI blocco ${source.wrap_idx}] Lunghezza cifrata diversa`);
      fs.writeSync(outFd, enc, 0, enc.length, source.enc_off);
      const readBack = readEncrypted(outFd, source.enc_off, source.enc_len);
      if (!readBack.plain.equals(patched) || readBack.low3 !== low3) throw new Error(`[UI blocco ${source.wrap_idx}] Verifica di ricifratura fallita`);
    }
  } finally {
    fs.closeSync(sourceFd);
    fs.closeSync(outFd);
  }
  const outStat = fs.statSync(OUT_DRC);
  if (outStat.size !== rawStat.size) throw new Error(`Dimensione archivio cambiata: ${outStat.size} != ${rawStat.size}`);
  if (totalLines !== expectedLines) throw new Error(`Numero di battute diverso dal preflight: ${totalLines} != ${expectedLines}`);
  console.log(JSON.stringify({ chaptersPatched, dialogueEntriesPatched: totalLines, orphanStringsPatched: orphanStrings, speakerLabelsPatched: speakerLabels, poolReferencesVerified: poolReferences, chapterMfcStringsPatched: chapterMfc, uiMfcStringsPatched: uiMfc, archiveBytes: outStat.size, output: OUT_DRC }, null, 2));
}

export { readEncrypted, parsePool, reconstructLine, repackChapter, verifyRepackedChapter, readPoolString, splitRawLine, findPoolReferences, validateChapterData };

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
