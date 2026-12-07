// Integrazione sui dati reali: solo conteggi nei log.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {readEncrypted, validateChapterData, repackChapter, verifyRepackedChapter} from './build_patch.mjs';

const read = p => JSON.parse(fs.readFileSync(p, 'utf8'));
const manifest = read('extracted/manifest.json');
const fd = fs.openSync('raw/muvluv16.rio.drcruo1', 'r');
const counts = {chapters: 0, pool_references: 0, orphan_strings: 0, nonsemantic_numeric_hits_ignored: 0, unexpected_bytecode_changes: 0, source_metadata_changes: 0};
try {
  for (const meta of manifest) {
    const source = read('extracted/chapters/' + meta.filename), target = read('translated/chapters/' + meta.filename);
    validateChapterData(source, target, meta.filename);
    const {plain} = readEncrypted(fd, meta.enc_off, meta.enc_len);
    const result = repackChapter(plain, meta, source, target, meta.filename);
    verifyRepackedChapter(result.plain, meta, source, target, result, meta.filename);
    assert.equal(result.references.size, source.entries.length * 2 + source.orphans.length, 'Copertura dei riferimenti incompleta');
    const allowed = new Set();
    for (const pos of result.references.keys()) for (let b = pos; b < pos + 4; b++) allowed.add(b);
    for (let i = 0; i < source.mfc_translatable.length; i++) {
      if (target.mfc_translatable[i].it === undefined) continue;
      const m = source.mfc_translatable[i];
      const start = m.off + (plain[m.off + 3] < 0xff ? 4 : 6);
      for (let b = start; b < m.end; b++) allowed.add(b);
    }
    for (let b = 0; b < meta.pool_start; b++) if (plain[b] !== result.plain[b] && !allowed.has(b)) counts.unexpected_bytecode_changes++;
    for (const orphan of source.orphans) if (!result.references.has(orphan.bc_hit)) counts.nonsemantic_numeric_hits_ignored++;
    const backup = 'reports/translation_completion_backup/' + meta.filename;
    if (fs.existsSync(backup)) {
      const before = read(backup), restored = structuredClone(target);
      for (let i = 0; i < restored.entries.length; i++) {
        restored.entries[i].it = before.entries[i].it;
        delete restored.entries[i].speaker_it;
      }
      for (const orphan of restored.orphans) { delete orphan.it; delete orphan.speaker_it; }
      if (JSON.stringify(restored) !== JSON.stringify(before)) counts.source_metadata_changes++;
    }
    counts.chapters++;
    counts.pool_references += result.references.size;
    counts.orphan_strings += source.orphans.length;
  }
} finally { fs.closeSync(fd); }
assert.equal(counts.unexpected_bytecode_changes, 0, 'Modifiche inattese al bytecode');
assert.equal(counts.source_metadata_changes, 0, 'Modifiche inattese ai metadati originali');
console.log(JSON.stringify({status: 'superato', ...counts}));
