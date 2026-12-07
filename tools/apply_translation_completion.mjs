import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import {readEncrypted, splitRawLine, validateChapterData, repackChapter, verifyRepackedChapter} from './build_patch.mjs';

const root = process.cwd();
const read = p => JSON.parse(fs.readFileSync(path.join(root, p), 'utf8'));
const speakers = read('tools/speaker_translation_map.json');
const orphanMap = read('tools/orphan_translation_map.json');
const manifest = read('extracted/manifest.json');
const sha = text => crypto.createHash('sha256').update(text).digest('hex');
const backup = path.join(root, 'reports', 'translation_completion_backup');
assert.ok(!fs.existsSync(backup), 'Backup gia presente: completamento gia applicato');
function localizeSpeaker(label) {
  if (speakers[label]) return speakers[label];
  if (!label.includes(' & ')) return label;
  const parts = label.split(' & ').map(p => speakers[p] ?? p);
  const last = parts.pop();
  return parts.join(', ') + (/^E/i.test(last) ? ' ed ' : ' e ') + last;
}
const soundMap = {cough: 'tossisce', sigh: 'sospira', slam: 'sbam', burp: 'rutto',
  gulp: 'glup', 'gulp gulp': 'glup glup', crunch: 'croc', squish: 'schiac', twang: 'tziiing',
  whoosh: 'fiuu', whooosh: 'fiuuu', swoosh: 'fiuu', fwoosh: 'fiuu', plop: 'plof',
  pat: 'pacca', gasp: 'sussulta', clank: 'clang'};
function completeBody(text) {
  return text.replace(/G-Bomb americane/g, 'Bombe G americane')
    .replace(/G-Bomb/g, 'Bomba G')
    .replace(/\bdestroyer\b/g, 'cacciatorpediniere')
    .replace(/dello shuttle/g, 'della navetta')
    .replace(/He-koto/g, 'Mikoto del mio mondo')
    .replace(/cover point/g, 'difesa di copertura')
    .replace(/Stuuupid!/g, 'Idiotaaa!')
    .replace(/ＤＲＡＷ/g, 'PAREGGIO')
    .replace(/\bWhoa\b/g, 'Uah')
    .replace(/\bNah\b/g, 'No')
    .replace(/\bEek\b|\bEep\b/g, 'Ah')
    .replace(/\*([^*\n]{1,55})\*/g, (full, inside) => {
      const m = /^(\s*)([A-Za-z]+(?: [A-Za-z]+)*)([!?.]*)(\s*)$/.exec(inside);
      if (!m) return full;
      const replacement = soundMap[m[2].toLowerCase()];
      return replacement ? `*${m[1]}${replacement}${m[3]}${m[4]}*` : full;
    });
}
const fd = fs.openSync(path.join(root, 'raw', 'muvluv16.rio.drcruo1'), 'r');
const staged = [], changes = [];
const counts = {dialogue_bodies_completed: 0, dialogue_labels_localized: 0, orphan_bodies_translated: 0, orphan_labels_localized: 0};
try {
  for (const meta of manifest) {
    const file = 'translated/chapters/' + meta.filename;
    const source = read('extracted/chapters/' + meta.filename), target = read(file);
    const original = JSON.stringify(target);
    for (const entry of target.entries) {
      if (typeof entry.it !== 'string') continue;
      const before = entry.it, after = completeBody(before);
      if (after !== before) {
        entry.it = after;
        counts.dialogue_bodies_completed++;
        changes.push({file, location: `entries[${entry.idx}].it`, kind: 'body', before_sha256: sha(before), after_sha256: sha(after)});
      }
      if (entry.style === 'dialogue') {
        const label = localizeSpeaker(entry.speaker_en);
        if (label !== entry.speaker_en) {
          entry.speaker_it = label;
          counts.dialogue_labels_localized++;
          changes.push({file, location: `entries[${entry.idx}].speaker_it`, kind: 'speaker', after_sha256: sha(label)});
        }
      }
    }
    for (let i = 0; i < source.orphans.length; i++) {
      const src = source.orphans[i], dst = target.orphans[i];
      if (!/[A-Za-z]/.test(src.text) || /[\u3040-\u30ff\u3400-\u9fff]/u.test(src.text)) continue;
      const parts = splitRawLine(src.text);
      assert.ok(orphanMap[parts.en] !== undefined, `Traduzione extra mancante: ${meta.chapter_num} #${i}`);
      dst.it = orphanMap[parts.en];
      const label = localizeSpeaker(parts.speaker_en);
      if (parts.style === 'dialogue' && label !== parts.speaker_en) { dst.speaker_it = label; counts.orphan_labels_localized++; }
      counts.orphan_bodies_translated++;
      changes.push({file, location: `orphans[${i}].it`, kind: 'orphan', before_sha256: sha(src.text), after_sha256: sha(dst.it)});
    }
    validateChapterData(source, target, meta.filename);
    const {plain} = readEncrypted(fd, meta.enc_off, meta.enc_len);
    const result = repackChapter(plain, meta, source, target, meta.filename);
    verifyRepackedChapter(result.plain, meta, source, target, result, meta.filename);
    if (JSON.stringify(target) !== original) staged.push({file, filename: meta.filename, data: target});
  }
} finally { fs.closeSync(fd); }
// Tutto il preflight e completato prima della prima scrittura ai JSON.
fs.mkdirSync(backup, {recursive: true});
for (const item of staged) fs.copyFileSync(path.join(root, item.file), path.join(backup, item.filename));
for (const item of staged) fs.writeFileSync(path.join(root, item.file), JSON.stringify(item.data, null, 2) + '\n', 'utf8');
const summary = {...counts, files_changed: staged.length, all_chapters_preflighted: manifest.length};
fs.writeFileSync(path.join(root, 'reports', 'translation_completion_changes.json'), JSON.stringify({schema_version: 1, summary, changes}, null, 2) + '\n', 'utf8');
console.log(JSON.stringify(summary));
