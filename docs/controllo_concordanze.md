# Controllo delle concordanze con spaCy

`tools/check_gender_agreement.py` analizza in sola lettura i campi `it` dei
capitoli, delle scelte e della UI. Segnala possibili discordanze di genere fra
articoli e nomi, aggettivi attributivi (inclusi possessivi e dimostrativi
annotati come determinanti) e nomi, aggettivi predicativi e soggetti espliciti.
Con `--check-number` controlla anche singolare e plurale.

## Esecuzione nel progetto

Durante la preparazione è stato installato un Python portabile in
`.runtime/python312`, con spaCy e il modello italiano `it_core_news_sm`.
Da PowerShell, nella cartella del progetto:

```powershell
.\.runtime\python312\python.exe tools\check_gender_agreement.py
```

Senza argomenti analizza `translated/chapters/*.json`, le relative stringhe MFC
e `translated/choices_ui.json`. Il report predefinito è
`reports/gender_agreement.json`. I file delle traduzioni e gli archivi non
vengono modificati. Lo script non apre la cartella `raw`.

Il terminale mostra solo conteggi, percorsi e diagnostica tecnica. Il report
predefinito contiene riferimenti JSON, `idx`, posizioni, regola e generi rilevati,
senza parole o frasi della storia. Per una revisione privata con il testo:

```powershell
.\.runtime\python312\python.exe tools\check_gender_agreement.py --include-text --report reports\gender_agreement_con_testo.json
```

`--include-text` aggiunge testo e parole solo al file report, che contiene quindi
spoiler; non li stampa nel terminale.

Per limitare il controllo a un file, passare il relativo percorso JSON come
argomento. Sono accettati più file o cartelle. L'analisi delle cartelle cerca
ricorsivamente i JSON e ignora quelli senza lo schema dei capitoli o della UI.
Evitare di includere la cartella del runtime fra gli input.

```powershell
.\.runtime\python312\python.exe tools\check_gender_agreement.py --check-number --fail-on-findings
```

Codici di uscita: `0` analisi completata, `1` segnalazioni presenti con
`--fail-on-findings`, `2` errore di input/modello/esecuzione, `130` interruzione.
Un'analisi fallita non certifica l'assenza di problemi; controllare data e
riepilogo del report, che potrebbe appartenere a una precedente esecuzione.

## Installazione con un altro Python

Richiede Python 3.10 o successivo e spaCy 3.8. Per un ambiente virtuale normale:

```powershell
py -3 -m venv .venv-spacy
.\.venv-spacy\Scripts\python.exe -m pip install -r tools\requirements-spacy.txt
.\.venv-spacy\Scripts\python.exe -m spacy download it_core_news_sm
.\.venv-spacy\Scripts\python.exe tools\check_gender_agreement.py
```

Si può scegliere un altro modello italiano installato tramite `--model`, per
esempio `it_core_news_lg`. L'esecuzione dell'analisi usa soltanto dati locali;
il download delle dipendenze e del modello richiede la rete. Non installa o
scarica pacchetti automaticamente quando viene eseguito il controllo.

Riferimenti: [morfologia e dipendenze spaCy](https://spacy.io/usage/linguistic-features),
[modelli italiani](https://spacy.io/models/it),
[elaborazione in batch](https://spacy.io/api/language#pipe).

## Interpretazione del report

Ogni segnalazione riporta:

- `file`, `location`, `idx`: file e campo da revisionare;
- `rule`: `article_noun`, `adjective_noun` o `predicate_subject`;
- `feature`: `Gender`, oppure `Number` con l'opzione corrispondente;
- `expected` e `observed`: tratti del controllore e dell'elemento concordato;
- `controller` e `dependent`: indici dei token, categorie grammaticali e intervalli
  `start` incluso / `end` escluso nel campo `it` originale;
- `text_sha256`: impronta del campo `it`, utile per riconoscere report diventati
  obsoleti dopo una modifica;
- `basis`: se `copular_lexicon`, un aggettivo frequente è stato recuperato dal
  lessico dopo un'analisi spaCy come verbo in presenza di una copula;
- `status`: sempre `da_revisionare`.

Gli offset contano caratteri Python, non byte o unità UTF-16. I codici `<CXX>`,
gli escape del motore e la parte giapponese dei titoli bilingui vengono
mascherati con spazi solo nella copia usata per l'analisi, conservando gli offset.
Lo script applica la regola editoriale dipendente da `meta.arc` al nome proprio
esplicito previsto dalla bibbia; non estende questa deduzione al cognome, al
parlante o a pronomi di riferimento incerto.

## Limiti

spaCy fornisce un'analisi statistica, non una certificazione grammaticale.
L'italiano narrativo, le frasi spezzate e i nomi giapponesi possono produrre
falsi positivi e negativi. Un report vuoto non garantisce concordanze perfette.
Le forme degli articoli vengono controllate anche tramite un lessico esplicito,
senza dedurne il genere soltanto dall'analisi statistica. Sono riconosciute
anche le preposizioni articolate collegate al nome come `ADP/case`.

Per ridurre le segnalazioni improprie, il controllo salta i generi mancanti o
ambigui, varie forme comuni/invariabili, il pronome `Lei` potenzialmente di
cortesia e gli aggettivi riferiti a controllori coordinati. L'articolo eliso
`l'` non rivela il genere. I possessivi concordano con il nome posseduto, non
con il possessore. Non si verifica l'accordo fra due nomi nei predicati nominali
(per esempio, "La vittima è un uomo").

Non verifica soggetti sottintesi, destinatari di battute, coreferenza fra
frasi, participi verbali o correttezza fonetica di `il/lo/un/uno`. Non applica
correzioni automaticamente. Non costruisce il pool del motore, quindi le
validazioni di repack rimangono responsabilità dello script di build.

## Verifiche dello script

I test usano soltanto frasi inventate e documenti annotati sintetici:

```powershell
.\.runtime\python312\python.exe tools\test_gender_agreement.py
```

Coprono errori intenzionali, frasi corrette, forme ambigue, coordinazioni,
possessivi, regola per arco, mascheramento dei codici, offset e assenza di testo
nei report predefiniti e nei log. La versione usata per le verifiche iniziali è
spaCy `3.8.18` con `it_core_news_sm` `3.8.0` su Python `3.12.10`.

## Revisione editoriale dei casi reali

I 1.135 avvisi della prima analisi sono stati letti nel contesto. Nei casi
ambigui sono stati confrontati il parlante, l'arco e i testi originali.
Le correzioni confermate e le relative ripetizioni interessano 49 righe in
15 capitoli. Non sono state applicate sostituzioni dedotte automaticamente
dal genere predetto dal modello.

- `reports/gender_agreement_before_review.json` conserva il report iniziale;
- `reports/gender_agreement_review.json` registra gli esiti per ciascun avviso
  e gli hash delle righe corrette, senza battute;
- `reports/gender_review_backup/` conserva i 15 JSON prima delle modifiche;
- `reports/gender_review_plan.json` contiene le sostituzioni editoriali approvate.

Nel registro, `riga_corretta` indica una riga in cui è stata confermata una
correzione: non significa necessariamente che il legame sintattico proposto
da spaCy fosse corretto. `falso_positivo` indica una concordanza già corretta
nel contesto; `confermato_originale` indica un accordo intenzionale verificato
nell'originale. Le ripetizioni corrette fuori dalle righe inizialmente
segnalate sono elencate nella sezione `changes`.

Il report prodotto da una nuova esecuzione dello script rimane un elenco di
ipotesi statistiche: non sopprime automaticamente i falsi positivi revisionati.
Per conoscere l'esito editoriale consultare il registro della revisione.

`tools/apply_gender_review.mjs` applica quel piano una sola volta, dopo aver
verificato gli hash del report, i riferimenti, i token, gli a capo e lo spazio
del pool. Interrompe l'esecuzione se il backup esiste già o se gli input sono
cambiati. I JSON corretti sono già stati salvati: non occorre rieseguirlo.
