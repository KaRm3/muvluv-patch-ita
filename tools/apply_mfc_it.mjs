import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const readJson = (p) => JSON.parse(fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, ''));
const mfcMap = readJson(path.join(ROOT, 'tools', 'mfc_translation_map.json'));
const uiMap = readJson(path.join(ROOT, 'tools', 'ui_translation_map.json'));
const overflows = [];
const dayNames = { Mon: 'lun', Tue: 'mar', Wed: 'mer', Thu: 'gio', Fri: 'ven', Sat: 'sab', Sun: 'dom' };
const titleMap = (en) => {
  const match = /^(Extra|Unlimited) (\d{1,2})\/(\d{1,2}) \((Mon|Tue|Wed|Thu|Fri|Sat|Sun)\)$/.exec(en);
  if (match) return `${match[1]} ${match[3]}/${match[2]} (${dayNames[match[4]]})`;
  if (en === 'Extra Epilogue') return 'Epilogo Extra';
  if (en === 'Unlimited Prologue') return 'Prologo Unlimited';
  if (en === 'Unlimited Epilogue') return 'Epilogo Unlimited';
  return undefined;
};
const lineBreaks = (s) => (s.match(/\r\n|\r|\n/g) || []).length;
function localizeRecord(record, map, context) {
  const text = record.text;
  if (context === 'ui' && map[text] !== undefined) {
    const translated = map[text];
    if (lineBreaks(text) !== lineBreaks(translated)) {
      throw new Error(`Ritorni a capo MFC diversi (${context}): ${text}`);
    }
    if (translated.length > text.length) {
      overflows.push({ context, english: text, translated, translatedLength: translated.length, available: text.length });
      return null;
    }
    if (translated.length > record.len_chars) {
      throw new Error(`Traduzione MFC troppo lunga (${context}, ${translated.length}/${record.len_chars}): ${text} => ${translated}`);
    }
    return translated;
  }
  const sep = text.lastIndexOf('|');
  let prefix = sep >= 0 ? text.slice(0, sep + 1) : '';
  let english = sep >= 0 ? text.slice(sep + 1) : text;
  const hasLatin = /[A-Za-z]/.test(english);
  let translated;
  if (!hasLatin) {
    if (context !== 'ui' || map[text] === undefined) return null;
    translated = map[text];
    prefix = '';
    english = text;
  } else {
    if (sep < 0 && /[ぁ-ゟ゠-ヿ一-龯]/.test(english)) return null;
    translated = map[english];
    if (translated === undefined && context === 'chapter') translated = titleMap(english);
  }
  if (translated === undefined) {
    if (/^(%[YmdHMS/:.-]+|\$[A-Z]+)$/.test(english)) return null;
    throw new Error(`Traduzione MFC mancante (${context}): ${english}`);
  }
  if (lineBreaks(english) !== lineBreaks(translated)) {
    throw new Error(`Ritorni a capo MFC diversi (${context}): ${english}`);
  }
  if (translated.length > english.length) {
    overflows.push({ context, english, translated, translatedLength: translated.length, available: english.length });
    return null;
  }
  const full = prefix + translated;
  if (full.length > record.len_chars) {
    throw new Error(`Traduzione MFC troppo lunga (${context}, ${full.length}/${record.len_chars}): ${text} => ${full}`);
  }
  return full;
}

const extDir = path.join(ROOT, 'extracted', 'chapters');
const transDir = path.join(ROOT, 'translated', 'chapters');
let chapterStrings = 0;
for (const filename of fs.readdirSync(extDir).filter((f) => f.endsWith('.json')).sort()) {
  const source = readJson(path.join(extDir, filename));
  const targetPath = path.join(transDir, filename);
  const target = readJson(targetPath);
  if (source.mfc_translatable.length !== target.mfc_translatable.length) throw new Error(`MFC count diverso: ${filename}`);
  for (let i = 0; i < source.mfc_translatable.length; i++) {
    const src = source.mfc_translatable[i];
    const dst = target.mfc_translatable[i];
    if (src.off !== dst.off || src.text !== dst.text) throw new Error(`MFC disallineato: ${filename} #${i}`);
    const translated = localizeRecord(src, mfcMap, 'chapter');
    if (translated !== null) {
      dst.it = translated;
      chapterStrings++;
    }
  }
  fs.writeFileSync(targetPath, `${JSON.stringify(target, null, 2)}\n`, 'utf8');
}

const uiSourcePath = path.join(ROOT, 'extracted', 'choices_ui.json');
const uiTargetPath = path.join(ROOT, 'translated', 'choices_ui.json');
const ui = readJson(uiSourcePath);
let uiStrings = 0;
for (let b = 0; b < ui.ui_blocks.length; b++) {
  for (let i = 0; i < ui.ui_blocks[b].strings.length; i++) {
    const record = ui.ui_blocks[b].strings[i];
    const translated = localizeRecord(record, uiMap, 'ui');
    if (translated !== null) {
      record.it = translated;
      uiStrings++;
    }
  }
}
fs.writeFileSync(uiTargetPath, `${JSON.stringify(ui, null, 2)}\n`, 'utf8');
console.log(JSON.stringify({ chapterMfcTranslated: chapterStrings, uiStringsTranslated: uiStrings, overflows, translatedUiFile: uiTargetPath }, null, 2));
