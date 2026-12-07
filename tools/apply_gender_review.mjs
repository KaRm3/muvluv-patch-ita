// Applica esclusivamente le correzioni gia revisionate nel piano editoriale.
// Non deduce correzioni dal genere predetto da spaCy e non stampa battute.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';

const root = process.cwd();
const read = p => JSON.parse(fs.readFileSync(path.join(root, p), 'utf8').replace(/^\uFEFF/, ''));
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const plan = read('reports/gender_review_plan.json');
const report = read(plan.source_report);
assert.equal(plan.reviewed_findings, report.findings.length, 'Revisione incompleta');
const filenames = fs.readdirSync(path.join(root, 'translated', 'chapters')).filter(f => f.endsWith('.json'));
const cache = new Map();
const chapterFiles = new Map();
for (const filename of filenames) {
  const file = `translated/chapters/${filename}`;
  const data = read(file);
  cache.set(file, data);
  chapterFiles.set(data.meta.chapter_num, file);
}
// I riferimenti del report devono corrispondere esattamente al testo corrente.
for (const f of report.findings) {
  const data = cache.get(f.file);
  assert.ok(data && /^entries\[\d+\]\.it$/.test(f.location), 'Riferimento non supportato');
  assert.equal(sha(data.entries[f.idx].it), f.text_sha256, `Report obsoleto: ${f.file} #${f.idx}`);
}

const staged = new Map();
const changes = [];
for (const edit of plan.edits) {
  const file = chapterFiles.get(edit.chapter);
  assert.ok(file, `Capitolo non trovato: ${edit.chapter}`);
  if (!staged.has(file)) staged.set(file, structuredClone(cache.get(file)));
  const entry = staged.get(file).entries[edit.idx];
  assert.ok(entry && entry.idx === edit.idx, `idx non valido: ${edit.chapter} #${edit.idx}`);
  assert.equal(entry.it.split(edit.old).length - 1, 1, `Sostituzione non univoca: ${edit.chapter} #${edit.idx}`);
  const before = entry.it;
  entry.it = entry.it.replace(edit.old, edit.new);
  assert.notEqual(entry.it, before);
  assert.ok(entry.it.trim());
  assert.ok(!/[【】「」]/.test(entry.it), `Delimitatori manuali: ${edit.chapter} #${edit.idx}`);
  changes.push({file, idx: edit.idx, finding: edit.finding ?? null, related: edit.related ?? null,
    before_sha256: sha(before), after_sha256: sha(entry.it)});
}

const tokens = s => [...s.matchAll(/<C[0-9A-F]{2}>/g)].map(m => m[0]);
const breaks = s => (s.match(/\n/g) || []).length;
function reconstruct(entry, text) {
  const lead = Buffer.from(entry.en_lead_hex || '', 'hex').toString('utf16le');
  const trail = Buffer.from(entry.en_trail_hex || '', 'hex').toString('utf16le');
  const body = text.replace(/<C([0-9A-F]{2})>/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
  return entry.style === 'dialogue' ? `${lead}【${entry.speaker_en || ''}】「${body}」${trail}` : `${lead}${body}${trail}`;
}
// Preflight completo prima di scrivere qualsiasi JSON tradotto.
for (const [file, data] of staged) {
  const source = read(file.replace('translated/', 'extracted/'));
  assert.equal(data.entries.length, source.entries.length, `Numero di idx: ${file}`);
  let delta = 0, savings = 0;
  for (let i = 0; i < source.entries.length; i++) {
    const src = source.entries[i], dst = data.entries[i];
    assert.equal(src.idx, i);
    assert.equal(dst.idx, i);
    assert.equal(dst.en, src.en);
    assert.equal(dst.jp, src.jp);
    if (src.en.trim()) {
      assert.ok(typeof dst.it === 'string' && dst.it.trim(), `Traduzione vuota: ${file} #${i}`);
      assert.deepEqual(tokens(dst.it), tokens(src.en), `Token diversi: ${file} #${i}`);
      assert.equal(breaks(dst.it), breaks(src.en), `A capo diversi: ${file} #${i}`);
      delta += reconstruct(src, dst.it).length - (src.en_raw ?? reconstruct(src, src.en)).length;
    }
    if (typeof src.jp_raw === 'string') savings += src.jp_raw.length - (src.jp_raw.endsWith('\x01') ? 1 : 0);
  }
  const minimumPoolChars = source.meta.char_count + delta - savings;
  assert.ok(minimumPoolChars >= 0 && minimumPoolChars <= source.meta.char_count, `Pool insufficiente: ${file}`);
}

const backupDir = path.join(root, 'reports', 'gender_review_backup');
assert.ok(!fs.existsSync(backupDir), 'Backup gia presente: piano gia applicato o da verificare');
fs.mkdirSync(backupDir, {recursive: true});
fs.copyFileSync(path.join(root, plan.source_report), path.join(root, 'reports', 'gender_agreement_before_review.json'), fs.constants.COPYFILE_EXCL);
for (const [file] of staged) fs.copyFileSync(path.join(root, file), path.join(backupDir, path.basename(file)));
for (const [file, data] of staged) fs.writeFileSync(path.join(root, file), JSON.stringify(data, null, 2) + '\n', 'utf8');

const changedRows = new Set(changes.map(c => `${c.file}:${c.idx}`));
const special = new Map(plan.special_decisions.map(d => [d.finding, d]));
const reviewed = report.findings.map((f, index) => {
  const selected = special.get(index);
  const changed = changedRows.has(`${f.file}:${f.idx}`);
  return {finding_index: index, file: f.file, location: f.location, idx: f.idx, rule: f.rule,
    original_text_sha256: f.text_sha256,
    status: selected?.status ?? (changed ? 'riga_corretta' : 'falso_positivo'),
    reason: selected?.reason ?? (changed ? 'correzione_editoriale_confermata' : 'concordanza_corretta_nel_contesto')};
});
const counts = {};
for (const f of reviewed) counts[f.status] = (counts[f.status] || 0) + 1;
const summary = {reviewed_findings: reviewed.length, changes: changes.length, changed_rows: changedRows.size,
  changed_files: staged.size, decisions: counts};
fs.writeFileSync(path.join(root, 'reports', 'gender_agreement_review.json'), JSON.stringify({
  schema_version: 1, source_report: 'gender_agreement_before_review.json', summary, changes, reviewed,
}, null, 2) + '\n', 'utf8');
console.log(JSON.stringify(summary));
