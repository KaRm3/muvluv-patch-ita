# Controllo delle parti non tradotte

`tools/audit_translation_coverage.mjs` confronta in un solo passaggio i JSON
estratti e tradotti. Non usa un modello NLP: la scansione dei testi richiede
circa un secondo su questo progetto.

```powershell
node tools\audit_translation_coverage.mjs
```

Il report `reports/translation_coverage.json` contiene conteggi, riferimenti
JSON e impronte del testo, senza battute. Il controllo comprende:

- tutti i 99 capitoli e la sequenza degli indici;
- campi `it` mancanti o vuoti dove l'originale non è vuoto;
- testo identico all'inglese dopo la normalizzazione;
- frammenti di almeno tre parole copiati dalla fonte;
- indicatori lessicali inglesi e termini non localizzati del glossario;
- etichette dei parlanti, scelte, titoli e UI;
- stringhe inglesi esterne alle coppie principali, nel campo `orphans`.

Nomi propri, onomatopee, prestiti italiani, titoli, esercizi di lingua e
scritture giapponesi citate possono legittimamente coincidere con l'originale.
I casi segnalati sono stati revisionati nel contesto. Le eccezioni confermate
sono registrate per impronta del testo normalizzato in
`tools/translation_audit_allowlist.json`: modificare la frase invalida
l'eccezione. I titoli bilingui conservano la metà giapponese, come previsto
dalla bibbia; le varianti giapponesi delle scelte restano disponibili per la
lingua originale. La patch traduce la modalità English del gioco.

## Residui completati

La revisione ha completato 122 stringhe inglesi aggiuntive, 1.443 etichette
dei parlanti (1.326 nelle coppie principali e 117 nelle stringhe aggiuntive)
e residui in 102 battute. I dettagli senza testo si trovano in
`reports/translation_completion_changes.json`; i JSON precedenti sono in
`reports/translation_completion_backup/`.

I campi sorgenti `en`, `jp`, `speaker_en` e `orphans[].text` rimangono intatti.
Le etichette italiane usano `speaker_it`. Per le stringhe aggiuntive il nuovo
campo `orphans[].it` contiene soltanto il corpo della battuta; i delimitatori
e i controlli esterni vengono ricostruiti dal builder. Le 122 stringhe
aggiuntive della lingua originale vengono conservate integralmente.

Il primo estrattore individuava `orphans[].bc_hit` cercando una coincidenza
numerica. In sette casi la prima coincidenza non era il riferimento al testo.
Il builder riconosce ora entrambe le strutture serializzate del motore,
verifica gli offset contro il pool sorgente e aggiorna tutti i 125.832
riferimenti reali. Non modifica valori numerici estranei. La verifica legge
il testo attraverso ciascun puntatore aggiornato, comprese le stringhe
aggiuntive e i dialoghi con più parlanti.

Prima di scrivere i JSON, `tools/apply_translation_completion.mjs` ha eseguito
il preflight di tutti i capitoli, inclusi token, a capo, capacità del pool e
riferimenti. Lo script è destinato a questa singola migrazione e si interrompe
se il backup è già presente.

## Controlli tecnici

```powershell
node tools\test_translation_completion.mjs
.\.runtime\python312\python.exe tools\audit_unlisted_mfc.py
node tools\build_patch.mjs
```

Il test di integrazione verifica che il bytecode cambi soltanto nei
riferimenti riconosciuti e nei testi MFC autorizzati, oltre all'integrità dei
metadati originali. Il controllo MFC esamina anche le stringhe escluse dalla
prima estrazione, distinguendo gli identificatori interni dal testo visibile.
Il builder verifica dimensioni, puntatori, controlli, stringhe aggiuntive e
ricifratura con rilettura dell'output.

Anche `python tools/build_patch.py` richiama il builder Node condiviso,
preservando le opzioni `--help` e `--chapters`. I comandi di build non
installano pacchetti e non modificano l'archivio in `raw`.

Il controllo riguarda i testi estratti e le strutture di script note. Non
è un riconoscimento del testo incorporato nelle immagini e non sostituisce
un passaggio visivo completo nel gioco.
