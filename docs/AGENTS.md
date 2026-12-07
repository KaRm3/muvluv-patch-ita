# Muv-Luv (Steam + Director's Cut) — Patch Italiana Integrale

## Struttura della cartella
- `raw/` — **SOLA LETTURA (NON MODIFICARE MAI)**. Contiene i backup intatti di `muvluv16.rio*` (~3.5 GB). Non fare grep né aprire questi file come testo.
- `docs/bibbia_traduzione_muvluv.txt` — Bibbia editoriale, glossario, schede personaggi e regole vincolanti di traduzione. **Va sempre rispettata al 100%.**
- `extracted/manifest.json` — Elenco dei 99 capitoli estratti da `raw/muvluv16.rio.drcruo1` (63 Extra, 36 Unlimited; 62.794 battute totali) con offset, metadati e margine minimo di espansione (`+38.7%`).
- `extracted/chapters/*.json` — Script estratti dei 99 capitoli, ciascuno con `meta`, `mfc_translatable`, `entries` (coppie `jp`/`en` già scomposte in modo lossless) e `orphans` (244 stringhe orfane totali sull'intero archivio, tutte con riferimento numerico nel bytecode).
- `extracted/choices_ui.json` — Stringhe MFC Unicode (`ff fe ff`) per scelte del giocatore, titoli bilingui (`JP\|EN`) e UI di sistema (671 stringhe nei capitoli + 12 blocchi UI extra con 102 stringhe).
- `tools/` — Script Python di estrazione, test e repacking.
- `translated/chapters/` — Cartella di destinazione dei JSON tradotti (stesso nome file di `extracted/chapters/`, aggiungendo il campo `"it"` a ogni entry).
- `translated/muvluv16.rio.drcruo1` — File finale patchato pronto da copiare in `C:\gamesfiles\Visual Novels\Muv-Luv\`.

## Specifiche tecniche verificate del motore rUGP (`muvluv16.exe`)
- **Archivio target:** modificare SOLO `muvluv16.rio.drcruo1` (copre il 100% dei capitoli di `base` + `ruo1` + scene Director's Cut).
- **Cifratura blocchi:** ogni blocco di script inizia dopo `WRAPPER_MAGIC = b"\x05\x6e\x03\x01\x00\x00"` + `tval:u32` (cioè a `wrap_off + 10`) ed è cifrato con `ReadEncrypted` / `write_encrypted` usando `RIO_KEY = 0x7E6B8CE2` (implementazione verificata byte-per-byte in `tools/test_freelen_repack.py`).
- **Pool UTF-16LE:** ogni capitolo contiene un pool UTF-16LE null-terminated (`\x00\x00`) di lunghezza fissa `char_count` caratteri UTF-16 a partire da `pool_start`. Il font nativo di `muvluv16.exe` supporta già tutti gli accenti italiani (`ÀÈÉÌÒÙ àèéìòù`) e il word-wrap automatico.
- **Puntatori nel bytecode:** ogni coppia JP/EN è indirizzata da `jp_ptr_pos` e `en_ptr_pos` (offset in caratteri UTF-16 dall'inizio del pool).
- **Strategia di repacking a dimensione invariata (già testata in-game):**
  1. Ricostruire il pool sostituendo ogni stringa `en` con la versione `it` ricostruita tramite `reconstruct_line(style, speaker_en, it_text, en_lead_hex, en_trail_hex)`.
  2. Se il nuovo pool supera `char_count * 2` byte, accorciare solo le stringhe `jp` delle coppie in `entries` (non usate quando il gioco è impostato su English) a `"\x01"` (se terminavano con `\x01`) o `""`, liberando ~40–55% di spazio extra. **Preservare sempre intatte le stringhe in `orphans`**, poiché risultano referenziate nel bytecode (`bc_hit != -1`).
  3. Riempire eventuale spazio residuo in coda con `\x00` fino a `char_count * 2` esatti.
  4. Aggiornare tutti i `jp_ptr_pos` e `en_ptr_pos` nel bytecode con i nuovi offset in caratteri UTF-16.
  5. Ricifrare con `write_encrypted(patched_plain, RIO_KEY, low3=meta["low3"])` verificando `len(patched_enc) == meta["enc_len"]` e sovrascrivere in-place a `meta["enc_off"]` nella copia `translated/muvluv16.rio.drcruo1` (partendo sempre da `raw/muvluv16.rio.drcruo1`).

## Regole vincolanti di traduzione e validazione
1. Leggi sempre `docs/bibbia_traduzione_muvluv.txt` prima di tradurre o scrivere script di traduzione.
2. **Genere di Mikoto Yoroi:** maschile in `Extra`, femminile in `Unlimited` (controlla sempre `meta.arc`).
3. **Suffissi giapponesi:** mantieni `-chan`, `-san`, `-kun`, `-sensei`, `-sama`, `-senpai` secondo la bibbia; in `Unlimited` traduci i gradi militari.
4. **Integrità tecnica:**
   - Non aggiungere mai `【...】` o `「...」` dentro il campo `"it"` (vengono reinseriti automaticamente in fase di repack).
   - Preserva esattamente tutti i token `<CXX>` presenti in `en` (es. `<C03>`, `<C05>`). Non copiare `<C03>` da `jp` se assenti in `en`.
   - Non inserire `\n` artificiali (word-wrap automatico).
   - Non saltare, fondere o riordinare mai gli `idx`.
5. **Validazione obbligatoria:** ogni script di build/traduzione deve verificare numero di `idx`, parità dei token `<CXX>`, assenza di stringhe vuote non intenzionali e `len(new_pool) <= char_count * 2` prima di scrivere l'output.
```[cite: 13]

Puoi salvarlo direttamente con questo comando PowerShell:

```powershell
$agents = @'
# Muv-Luv (Steam + Director's Cut) — Patch Italiana Integrale

## Struttura della cartella
- `raw/` — **SOLA LETTURA (NON MODIFICARE MAI)**. Contiene i backup intatti di `muvluv16.rio*` (~3.5 GB). Non fare grep né aprire questi file come testo.
- `docs/bibbia_traduzione_muvluv.txt` — Bibbia editoriale, glossario, schede personaggi e regole vincolanti di traduzione. **Va sempre rispettata al 100%.**
- `extracted/manifest.json` — Elenco dei 99 capitoli estratti da `raw/muvluv16.rio.drcruo1` (63 Extra, 36 Unlimited; 62.794 battute totali) con offset, metadati e margine minimo di espansione (`+38.7%`).
- `extracted/chapters/*.json` — Script estratti dei 99 capitoli, ciascuno con `meta`, `mfc_translatable`, `entries` (coppie `jp`/`en` già scomposte in modo lossless) e `orphans` (244 stringhe orfane totali sull'intero archivio, tutte con riferimento numerico nel bytecode).
- `extracted/choices_ui.json` — Stringhe MFC Unicode (`ff fe ff`) per scelte del giocatore, titoli bilingui (`JP\|EN`) e UI di sistema (671 stringhe nei capitoli + 12 blocchi UI extra con 102 stringhe).
- `tools/` — Script Python di estrazione, test e repacking.
- `translated/chapters/` — Cartella di destinazione dei JSON tradotti (stesso nome file di `extracted/chapters/`, aggiungendo il campo `"it"` a ogni entry).
- `translated/muvluv16.rio.drcruo1` — File finale patchato pronto da copiare in `C:\gamesfiles\Visual Novels\Muv-Luv\`.

## Specifiche tecniche verificate del motore rUGP (`muvluv16.exe`)
- **Archivio target:** modificare SOLO `muvluv16.rio.drcruo1` (copre il 100% dei capitoli di `base` + `ruo1` + scene Director's Cut).
- **Cifratura blocchi:** ogni blocco di script inizia dopo `WRAPPER_MAGIC = b"\x05\x6e\x03\x01\x00\x00"` + `tval:u32` (cioè a `wrap_off + 10`) ed è cifrato con `ReadEncrypted` / `write_encrypted` usando `RIO_KEY = 0x7E6B8CE2` (implementazione verificata byte-per-byte in `tools/test_freelen_repack.py`).
- **Pool UTF-16LE:** ogni capitolo contiene un pool UTF-16LE null-terminated (`\x00\x00`) di lunghezza fissa `char_count` caratteri UTF-16 a partire da `pool_start`. Il font nativo di `muvluv16.exe` supporta già tutti gli accenti italiani (`ÀÈÉÌÒÙ àèéìòù`) e il word-wrap automatico.
- **Puntatori nel bytecode:** ogni coppia JP/EN è indirizzata da `jp_ptr_pos` e `en_ptr_pos` (offset in caratteri UTF-16 dall'inizio del pool).
- **Strategia di repacking a dimensione invariata (già testata in-game):**
  1. Ricostruire il pool sostituendo ogni stringa `en` con la versione `it` ricostruita tramite `reconstruct_line(style, speaker_en, it_text, en_lead_hex, en_trail_hex)`.
  2. Se il nuovo pool supera `char_count * 2` byte, accorciare solo le stringhe `jp` delle coppie in `entries` (non usate quando il gioco è impostato su English) a `"\x01"` (se terminavano con `\x01`) o `""`, liberando ~40–55% di spazio extra. **Preservare sempre intatte le stringhe in `orphans`**, poiché risultano referenziate nel bytecode (`bc_hit != -1`).
  3. Riempire eventuale spazio residuo in coda con `\x00` fino a `char_count * 2` esatti.
  4. Aggiornare tutti i `jp_ptr_pos` e `en_ptr_pos` nel bytecode con i nuovi offset in caratteri UTF-16.
  5. Ricifrare con `write_encrypted(patched_plain, RIO_KEY, low3=meta["low3"])` verificando `len(patched_enc) == meta["enc_len"]` e sovrascrivere in-place a `meta["enc_off"]` nella copia `translated/muvluv16.rio.drcruo1` (partendo sempre da `raw/muvluv16.rio.drcruo1`).

## Regole vincolanti di traduzione e validazione
1. Leggi sempre `docs/muv-luv-bibbia.md` prima di tradurre o scrivere script di traduzione.
2. **Genere di Mikoto Yoroi:** maschile in `Extra`, femminile in `Unlimited` (controlla sempre `meta.arc`).
3. **Suffissi giapponesi:** mantieni `-chan`, `-san`, `-kun`, `-sensei`, `-sama`, `-senpai` secondo la bibbia; in `Unlimited` traduci i gradi militari.
4. **Integrità tecnica:**
   - Non aggiungere mai `【...】` o `「...」` dentro il campo `"it"` (vengono reinseriti automaticamente in fase di repack).
   - Preserva esattamente tutti i token `<CXX>` presenti in `en` (es. `<C03>`, `<C05>`). Non copiare `<C03>` da `jp` se assenti in `en`.
   - Non inserire `\n` artificiali (word-wrap automatico).
   - Non saltare, fondere o riordinare mai gli `idx`.
5. **Validazione obbligatoria:** ogni script di build/traduzione deve verificare numero di `idx`, parità dei token `<CXX>`, assenza di stringhe vuote non intenzionali e `len(new_pool) <= char_count * 2` prima di scrivere l'output.
'@