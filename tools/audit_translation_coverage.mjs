// Scansione lineare dei JSON: copertura, copia dell'inglese e residui misti.
// Non richiede modelli NLP e non stampa testo della storia.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const root = process.cwd();
const reportPath = process.argv[2] || 'reports/translation_coverage.json';
const read = p => JSON.parse(fs.readFileSync(path.join(root, p), 'utf8').replace(/^\uFEFF/, ''));
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const words = s => (s.normalize('NFKC').replace(/<C[0-9A-F]{2}>/gi, '').toLowerCase().match(/[\p{Script=Latin}]+(?:['’][\p{Script=Latin}]+)*/gu) || []);
const normalize = s => words(s).join(' ');
const japanese = s => /[\u3040-\u30ff\u3400-\u9fff]/u.test(s);
const names = new Set(('takeru shirogane sumika kagami meiya mitsurugi chizuru sakaki kei ayamine miki tamase tama mikoto yoroi yuuko kouzuki marimo jinguuji kasumi yashiro mana tsukuyomi tatsumi kamiyo yukino tomoe minagi ebisu haruko kashiwagi akane suzumiya paul radhabinod sakon genjousai yuuhi koubuin jiiya takahashi yuuta suiko jingorou sagiri kamiya kawazoe morooka moro oka kyozuka valgern on kaizer hakuryo hiiragi fubuki gekishin shiranui takemikazuchi phantom eagle xao myun drill milky punch alternative extra unlimited beta tsf gps type xbox playstation pc windows xbox sega nintendo mars mitsubishi').split(' '));
for (const name of ['red', 'blue', 'yellow', 'green', 'brown', 'shovel', "moro'oka"]) names.add(name);
const neutral = new Set(('ah oh eh uh ahh ahhh ohh ugh agh ngh nngh nnngh nnnngh mh mm mmm mmmm hmm hm hmmm hmmmm mhm mhh mhhh ng nn nnn nnnn huh grr grrr grrrr aah aaah aaaah wah waaah waah kyaaaah kyaaaaah gyaaaaah gyaaaaaah awawa awawawa awa heh hehe hehehe eheheh hahaha ahaha ahahaha ha haa haaah he hi no nope wow okay ok boom ping pong mahjong kyudo kyūdō yakisoba udon soba matsutake sushi sashimi sukiyaki karaoke anime manga club robot computer snack joystick cockpit combo camera radio tennis lacrosse baseball softball basket hotel party pizza whisky whisky bikini internet shock relax link start menu save load').split(' '));
for (const word of ['nope', 'start', 'save', 'load']) neutral.delete(word);
const markers = new Set(('the and you your yours yourself yourselves he she they them their theirs we our ours myself himself herself themselves this that these those what where when why who whom how which with without because although something anything nothing someone anyone everyone everything never always please thanks thank sorry yes yeah alright right really just very enough again gonna wanna gotta would should could must shall will been being have has had were was does did doing do not don’t doesn’t didn’t can’t isn’t aren’t wasn’t weren’t won’t wouldn’t shouldn’t couldn’t haven’t hasn’t hadn’t it’s i’m i’ve i’ll i’d you’re you’ve you’ll we’re we’ve we’ll they’re they’ve they’ll let’s').replaceAll('’', "'").split(' '));
markers.delete('do'); // omografo del verbo italiano dare
markers.delete('gonna'); // nome italiano, non necessariamente gonna inglese
const forbidden = /\b(?:surface pilots?|surface fighters?|fortified suits?|jump units?|class rep(?:resentative)?|training squad|combat simulator|close.combat blade|assault cannon|G[- ]Bombs?|G[- ]Elements?|UN forces|UN military|United Nations|Laser.class|Grappler.class|Destroyer.class|Soldier.class|Warrior.class|Tank.class|Fort.class|copy that)\b/gi;
const englishRoles = /\b(?:destroyer|captain|sergeant|undersecretary|headquarters|cadets?|squad|commander|officers?|teacher|sir|ma.am|chief|school|academy|enemy|enemies|assault|combat|surface)\b/i;
const allowedFile = path.join(root, 'tools', 'translation_audit_allowlist.json');
const allowed = fs.existsSync(allowedFile) ? read('tools/translation_audit_allowlist.json') : {phrases: []};
const phrases = new Set(allowed.phrases.map(normalize));
const safeWord = w => names.has(w) || neutral.has(w) || w.length === 1 || /^(chan|san|kun|sensei|sama|senpai)$/.test(w);
const safeOnly = text => {
  if (phrases.has(normalize(text))) return true;
  const clean = text.replace(/-(?:ch+a+n+|s+a+n+|k+u+n+|s+a+m+a+|sensei|senpai)/gi, '');
  return words(clean).every(w => safeWord(w) || safeWord(w.replace(/(.)\1{2,}/g, '$1$1')));
};
const counts = {chapters: 0, dialogue_nonempty: 0, dialogue_empty_controls: 0, mfc_translated: 0, japanese_variants: 0, ui_placeholders: 0, orphan_english: 0, orphan_translated: 0, orphan_other_preserved: 0, speaker_labels_localized: 0, orphan_labels_localized: 0};
const missing = [], candidates = [], labels = new Map(), identicalGroups = new Map();
function inspect(file, location, original, translated) {
  if (/^\$[A-Z]+$/.test(translated)) return;
  if (allowed.reviewed_hashes?.[sha(normalize(translated))]) return;
  const wt = words(translated), en = words(original), same = normalize(translated) === normalize(original);
  const reasons = [];
  const glossary = [...translated.matchAll(forbidden)];
  if (glossary.length) reasons.push('english_glossary_term');
  if (englishRoles.test(translated)) reasons.push('english_role_or_term');
  if (wt.length && same && !safeOnly(translated)) reasons.push('unchanged_source');
  const hits = wt.filter(w => markers.has(w.replaceAll('’', "'")));
  if (hits.length && !safeOnly(translated)) reasons.push('english_marker');
  if (wt.length >= 3 && !same) {
    const sourceTriples = new Set(en.slice(0, -2).map((_, i) => en.slice(i, i + 3).join(' ')));
    for (let i = 0; i + 2 < wt.length; i++) {
      const span = wt.slice(i, i + 3);
      if (sourceTriples.has(span.join(' ')) && !span.every(safeWord)) { reasons.push('copied_source_span'); break; }
    }
  }
  if (japanese(translated) && !translated.includes('|')) reasons.push('japanese_in_italian');
  if (reasons.length && !phrases.has(normalize(translated))) {
    candidates.push({file, location, reasons: [...new Set(reasons)], text_sha256: sha(translated)});
    if (same) {
      const key = normalize(translated);
      const g = identicalGroups.get(key) || {text_sha256: sha(translated), occurrences: 0, examples: []};
      g.occurrences++;
      if (g.examples.length < 3) g.examples.push({file, location});
      identicalGroups.set(key, g);
    }
  }
}
function mfc(file, location, source, target, ui = false) {
  if (typeof target.it === 'string' && target.it.trim()) {
    counts.mfc_translated++;
    const sep = source.text.lastIndexOf('|');
    inspect(file, location + '.it', sep >= 0 ? source.text.slice(sep + 1) : source.text, sep >= 0 ? target.it.slice(target.it.lastIndexOf('|') + 1) : target.it);
  } else if (source.text === '\uFE00\u03FF\u0400') counts.ui_placeholders++;
  else if (japanese(source.text)) counts.japanese_variants++;
  else if (/^(?:-?\d+|\/\s*\d+|%[A-Za-z/:. -]+)$/.test(source.text)) counts.ui_placeholders++;
  else missing.push({file, location, kind: ui ? 'ui' : 'mfc'});
}
for (const meta of read('extracted/manifest.json')) {
  const file = 'translated/chapters/' + meta.filename;
  const source = read('extracted/chapters/' + meta.filename), target = read(file);
  counts.chapters++;
  if (source.entries.length !== target.entries.length) throw Error('Numero di idx diverso');
  for (let i = 0; i < source.entries.length; i++) {
    const s = source.entries[i], t = target.entries[i];
    if (s.idx !== t.idx || s.idx !== i) throw Error('Sequenza idx non valida');
    if (!s.en.trim()) { counts.dialogue_empty_controls++; continue; }
    counts.dialogue_nonempty++;
    if (typeof t.it !== 'string' || !t.it.trim()) missing.push({file, location: `entries[${i}].it`, kind: 'dialogue'});
    else inspect(file, `entries[${i}].it`, s.en, t.it);
    if (s.style === 'dialogue') {
      if (t.speaker_it && t.speaker_it !== s.speaker_en) counts.speaker_labels_localized++;
      else if (!safeOnly(s.speaker_en)) {
        const label = labels.get(s.speaker_en) || {occurrences: 0, examples: []};
        label.occurrences++;
        if (label.examples.length < 2) label.examples.push({file, idx: i});
        labels.set(s.speaker_en, label);
      }
    }
  }
  for (let i = 0; i < source.mfc_translatable.length; i++) mfc(file, `mfc_translatable[${i}]`, source.mfc_translatable[i], target.mfc_translatable[i]);
  for (let i = 0; i < source.orphans.length; i++) {
    const s = source.orphans[i], t = target.orphans[i];
    if (!/[A-Za-z]/.test(s.text) || japanese(s.text)) { counts.orphan_other_preserved++; continue; }
    counts.orphan_english++;
    const mid = s.text.replace(/^[\x00-\x1f]+|[\x00-\x1f]+$/g, '');
    const match = /^【([^】]+)】「([\s\S]*)」$/.exec(mid);
    const body = match ? match[2] : mid;
    if (match) {
      if (t.speaker_it && t.speaker_it !== match[1]) counts.orphan_labels_localized++;
      else if (!safeOnly(match[1])) {
        const label = labels.get(match[1]) || {occurrences: 0, examples: []};
        label.occurrences++;
        if (label.examples.length < 2) label.examples.push({file, orphan: i});
        labels.set(match[1], label);
      }
    }
    if (typeof t.it !== 'string' || !t.it.trim()) missing.push({file, location: `orphans[${i}].it`, kind: 'orphan'});
    else { counts.orphan_translated++; inspect(file, `orphans[${i}].it`, body, t.it); }
  }
}
const uiSource = read('extracted/choices_ui.json'), ui = read('translated/choices_ui.json');
for (let b = 0; b < uiSource.ui_blocks.length; b++) for (let i = 0; i < uiSource.ui_blocks[b].strings.length; i++) mfc('translated/choices_ui.json', `ui_blocks[${b}].strings[${i}]`, uiSource.ui_blocks[b].strings[i], ui.ui_blocks[b].strings[i], true);
const report = {schema_version: 1, method: 'source_alignment_and_lexical_scan', counts,
  missing, candidates, unchanged_groups: [...identicalGroups.values()], speaker_labels: [...labels.entries()].map(([source, info]) => ({source, ...info})),
  limitations: ['Controllo dei testi estratti per la modalita English; le varianti giapponesi e la meta JP dei titoli restano originali.', 'Nomi propri, prestiti italiani, interiezioni e sigle possono coincidere con il testo inglese.', 'La scansione produce candidati da revisionare; non certifica testo in immagini o schermate non estratte.']};
fs.mkdirSync(path.dirname(path.resolve(root, reportPath)), {recursive: true});
fs.writeFileSync(path.resolve(root, reportPath), JSON.stringify(report, null, 2) + '\n', 'utf8');
console.log(JSON.stringify({counts, missing: missing.length, candidates: candidates.length, unchanged_groups: identicalGroups.size, speaker_labels: labels.size, report: reportPath}));
