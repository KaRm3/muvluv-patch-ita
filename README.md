# Muv-Luv — traduzione italiana

Progetto amatoriale per la traduzione italiana di *Muv-Luv*. La repository contiene i JSON localizzati, gli strumenti di estrazione e ricostruzione e la documentazione editoriale.

## Contenuti e dati esclusi

La repository GitHub viene creata privata. I JSON tradotti includono anche metadati e testo sorgente necessari a identificare con precisione le stringhe del gioco.

Non vengono caricati gli archivi originali, i file estratti dal gioco né l'archivio patch compilato. Per ricostruire la patch serve una copia legittimamente ottenuta del gioco; i relativi file restano sul computer dell'utente e sono esclusi da Git.

## Ricostruire la patch

Prerequisiti: Windows, Python 3 e Node.js.

1. Copiare l'archivio originale `muvluv16.rio.drcruo1` in `raw/muvluv16.rio.drcruo1`.
2. Eseguire `python tools\extract_all_for_translation.py` per generare localmente i dati di base usati dal builder.
3. Eseguire `node tools\build_patch.mjs`.

L'archivio risultante viene scritto in `translated/muvluv16.rio.drcruo1` ed è ignorato da Git.

## Controlli

- `python tools\check_gender_agreement.py` controlla possibili discordane grammaticali.
- `node tools\audit_translation_coverage.mjs` controlla la copertura dei campi tradotti.

Le segnalazioni automatiche richiedono revisione: possono includere falsi positivi.
