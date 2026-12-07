"""Controllo in sola lettura delle concordanze italiane nei JSON della patch.

I report non contengono parole della storia salvo --include-text. Gli offset
sono indici di caratteri Python (non byte o unita UTF-16), relativi al campo it.
Le segnalazioni sono ipotesi da revisionare, non correzioni automatiche.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORT = ROOT / "reports" / "gender_agreement.json"
CONTROL = re.compile(r"<C[0-9A-Fa-f]{2}>|\\[A-Za-z|]|[\x00-\x08\x0b\x0c\x0e-\x1f]")
JAPANESE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff]")
ARTICLES = {
    **{s: ("Masc", "Sing") for s in ("il", "lo", "un", "uno")},
    **{s: ("Fem", "Sing") for s in ("la", "una", "un'")},
    **{s: ("Masc", "Plur") for s in ("i", "gli")},
    "le": ("Fem", "Plur"),
    "l'": (None, "Sing"),
}
# Le preposizioni articolate possono essere annotate come ADP/case.
for _prefix in ("de", "a", "da", "ne", "su"):
    for _suffix, _features in {
        "l": ("Masc", "Sing"), "llo": ("Masc", "Sing"),
        "lla": ("Fem", "Sing"), "i": ("Masc", "Plur"),
        "gli": ("Masc", "Plur"), "lle": ("Fem", "Plur"),
        "ll'": (None, "Sing"),
    }.items():
        ARTICLES[_prefix + _suffix] = _features
ARTICLES.update({"col": ("Masc", "Sing"), "coi": ("Masc", "Plur")})
NOMINAL = {"NOUN", "PROPN", "PRON"}
SUBJECT_DEPS = {"nsubj", "nsubj:pass"}
COMMON_ADJECTIVES = {"entusiasta", "ipocrita", "idiota", "pessimista", "ottimista"}
COMMON_NOUNS = {
    "pilota", "atleta", "artista", "collega", "cantante", "insegnante", "presidente",
    "eishi", "autista", "dentista", "giornalista", "pianista", "musicista", "regista",
    "specialista", "economista", "terrorista", "protagonista", "professionista",
}
# Forme frequenti, talvolta scambiate per verbi finiti dal modello ("e stanca").
# Il recupero di un VERB avviene solo in presenza di una copula esplicita.
ADJECTIVE_FORMS = {
    stem + ending: (gender, number)
    for stem in ("stanc", "pront", "convint", "sicur", "content", "bell", "ross", "bianc", "nervos")
    for ending, gender, number in (("o", "Masc", "Sing"), ("a", "Fem", "Sing"), ("hi" if stem.endswith("c") else "i", "Masc", "Plur"), ("he" if stem.endswith("c") else "e", "Fem", "Plur"))
}
RULE_LABELS = {
    "article_noun": "articolo e nome",
    "adjective_noun": "aggettivo e nome",
    "predicate_subject": "aggettivo predicativo e soggetto esplicito",
}


class AuditError(Exception):
    """Errore diagnosticabile senza stampare testo degli input."""


@dataclass(frozen=True)
class Record:
    file: str
    location: str
    text: str
    arc: str = ""
    idx: int | None = None


def mask_controls(text: str) -> str:
    """Maschera i codici e l'eventuale titolo JP preservando tutti gli offset."""
    sep = text.rfind("|")
    if sep >= 0 and JAPANESE.search(text[:sep]):
        text = " " * (sep + 1) + text[sep + 1:]
    return CONTROL.sub(lambda m: " " * len(m.group()), text)


def display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AuditError(f"JSON non leggibile: {display_path(path)} ({type(exc).__name__})") from None


def discover_files(inputs: list[Path]) -> list[Path]:
    found = set()
    raw = (ROOT / "raw").resolve()
    for path in inputs:
        path = path.resolve()
        if path == raw or raw in path.parents:
            raise AuditError("La cartella raw non e un input consentito.")
        if path.is_dir():
            candidates = path.rglob("*.json")
        elif path.is_file() and path.suffix.lower() == ".json":
            candidates = [path]
        else:
            raise AuditError(f"Input JSON non trovato: {display_path(path)}")
        for candidate in candidates:
            candidate = candidate.resolve()
            if raw not in candidate.parents:
                found.add(candidate)
    if not found:
        raise AuditError("Nessun file JSON da analizzare.")
    return sorted(found)


def load_records(files: Iterable[Path], stats: Counter) -> list[Record]:
    records = []
    for path in files:
        data = read_json(path)
        name = display_path(path)
        if not isinstance(data, dict):
            raise AuditError(f"Struttura JSON non riconosciuta: {name}")
        arc = str(data.get("meta", {}).get("arc", ""))
        items = []
        if "entries" in data:
            entries = data["entries"]
            if not isinstance(entries, list):
                raise AuditError(f"entries non e una lista: {name}")
            stats["files"] += 1
            for i, entry in enumerate(entries):
                if not isinstance(entry, dict) or entry.get("idx") != i:
                    raise AuditError(f"Sequenza idx non valida: {name}, entries[{i}]")
                items.append((f"entries[{i}].it", entry, i, True))
            for i, entry in enumerate(data.get("mfc_translatable", [])):
                items.append((f"mfc_translatable[{i}].it", entry, None, False))
            for i, entry in enumerate(data.get("orphans", [])):
                if "it" in entry:
                    items.append((f"orphans[{i}].it", entry, None, False))
        elif "ui_blocks" in data:
            stats["files"] += 1
            for b, block in enumerate(data["ui_blocks"]):
                for i, entry in enumerate(block["strings"]):
                    items.append((f"ui_blocks[{b}].strings[{i}].it", entry, None, False))
        else:
            stats["ignored_files"] += 1
            continue
        for location, entry, idx, required in items:
            text = entry.get("it")
            if text is not None and not isinstance(text, str):
                raise AuditError(f"Campo it non testuale: {name}, {location}")
            if not text or not text.strip():
                if required and str(entry.get("en", "")).strip():
                    raise AuditError(f"Traduzione mancante: {name}, {location}")
                stats["skipped_empty_or_untranslated"] += 1
                continue
            if not any(c.isalpha() for c in mask_controls(text)):
                stats["skipped_nonlinguistic"] += 1
                continue
            records.append(Record(name, location, text, arc, idx))
    if not records:
        raise AuditError("Nessun campo it analizzabile negli input.")
    return records


def normalized(text: str) -> str:
    return text.casefold().replace("\u2019", "'").replace("\u2018", "'")


def is_adjective(token: Any) -> bool:
    return token.pos_ == "ADJ" or (
        token.pos_ == "VERB" and normalized(token.text) in ADJECTIVE_FORMS
        and any(base_dep(c) == "cop" for c in token.children)
    )


def features(token: Any, feature: str, arc: str) -> set[str]:
    """Forme certe degli articoli; per gli altri token usa la morfologia spaCy."""
    word = normalized(token.text)
    if token.pos_ in {"DET", "ADP"} and word in ARTICLES:
        value = ARTICLES[word][0 if feature == "Gender" else 1]
        return {value} if value else set()
    if is_adjective(token) and word in ADJECTIVE_FORMS:
        return {ADJECTIVE_FORMS[word][0 if feature == "Gender" else 1]}
    if feature == "Gender":
        # Regola editoriale applicata solo al nome esplicito, non al parlante
        # o a un cognome potenzialmente condiviso da piu personaggi.
        if token.pos_ == "PROPN" and word.split("-")[0] == "mikoto":
            value = {"extra": "Masc", "unlimited": "Fem"}.get(arc.casefold())
            if value:
                return {value}
            return set()
        if token.pos_ in {"NOUN", "PROPN"} and word in {"tsf", "beta"}:
            return {"Masc"}
        # La morfologia statistica puo inventare un genere per forme comuni.
        if token.pos_ == "ADJ":
            number = set(token.morph.get("Number"))
            lemma = normalized(token.lemma_)
            if number == {"Sing"} and (word.endswith("e") or word in COMMON_ADJECTIVES or word.endswith("ista")):
                return set()
            if number == {"Plur"} and word.endswith("i") and (lemma.endswith("e") or lemma in COMMON_ADJECTIVES or lemma.endswith("ista")):
                return set()
        if token.pos_ == "PRON" and word == "lei":
            # Puo essere il Lei di cortesia rivolto a un uomo.
            return set()
        if token.pos_ == "NOUN" and word in COMMON_NOUNS:
            # Nei nomi di genere comune l'articolo esplicito disambigua il
            # genere grammaticale per l'aggettivo, senza imporlo al nome.
            genders = {
                ARTICLES[normalized(c.text)][0]
                for c in token.children
                if c.pos_ == "DET" and base_dep(c) == "det"
                and normalized(c.text) in ARTICLES and ARTICLES[normalized(c.text)][0]
            }
            return genders if len(genders) == 1 else set()
    return set(token.morph.get(feature))


def base_dep(token: Any) -> str:
    return token.dep_.split(":", 1)[0]


def coordinated(token: Any) -> bool:
    return base_dep(token) == "conj" or any(base_dep(c) == "conj" for c in token.children)


def agreement_pairs(doc: Any) -> Iterable[tuple[str, Any, Any]]:
    """Restituisce (regola, controllore, elemento da concordare)."""
    for token in doc:
        dep = base_dep(token)
        if token.head.pos_ in {"NOUN", "PROPN"}:
            if token.pos_ == "DET" and dep == "det":
                rule = "article_noun" if normalized(token.text) in ARTICLES else "adjective_noun"
                yield rule, token.head, token
            elif token.pos_ == "ADP" and dep == "case" and normalized(token.text) in ARTICLES:
                yield "article_noun", token.head, token
            elif is_adjective(token) and dep == "amod" and not coordinated(token.head):
                yield "adjective_noun", token.head, token
        if token.pos_ == "ADJ" and dep == "conj":
            head = token.head
            visited = set()
            while head.pos_ == "ADJ" and base_dep(head) == "conj" and head.i not in visited:
                visited.add(head.i)
                head = head.head
            if head.pos_ == "ADJ" and base_dep(head) == "amod" and head.head.pos_ in {"NOUN", "PROPN"} and not coordinated(head.head):
                yield "adjective_noun", head.head, token
        if is_adjective(token):
            predicate = token
            if dep == "conj" and token.head.pos_ == "ADJ":
                predicate = token.head
            subjects = [c for c in predicate.children if c.dep_ in SUBJECT_DEPS]
            if len(subjects) == 1 and subjects[0].pos_ in NOMINAL and not coordinated(subjects[0]):
                yield "predicate_subject", subjects[0], token


def token_ref(token: Any, record: Record, include_text: bool) -> dict:
    start, end = token.idx, token.idx + len(token.text)
    ref = {"token_index": token.i, "start": start, "end": end, "pos": token.pos_, "dependency": token.dep_}
    if include_text:
        ref["text"] = record.text[start:end]
    return ref


def check_doc(doc: Any, record: Record, include_text: bool = False, check_number: bool = False) -> list[dict]:
    findings = []
    seen = set()
    for rule, controller, dependent in agreement_pairs(doc):
        for feature in (("Gender", "Number") if check_number else ("Gender",)):
            expected = features(controller, feature, record.arc)
            actual = features(dependent, feature, record.arc)
            key = (feature, controller.i, dependent.i)
            # Valori assenti o ambigui non costituiscono una discordanza certa.
            if key in seen or len(expected) != 1 or len(actual) != 1 or expected == actual:
                continue
            seen.add(key)
            finding = {
                "file": record.file, "location": record.location, "idx": record.idx,
                "text_sha256": hashlib.sha256(record.text.encode("utf-8")).hexdigest(),
                "rule": rule, "feature": feature, "expected": sorted(expected), "observed": sorted(actual),
                "basis": "copular_lexicon" if dependent.pos_ == "VERB" else "morphology_and_dependency",
                "controller": token_ref(controller, record, include_text),
                "dependent": token_ref(dependent, record, include_text),
                "status": "da_revisionare",
            }
            if include_text:
                finding["text"] = record.text
            findings.append(finding)
    return findings


def load_model(name: str) -> Any:
    try:
        import spacy
    except ImportError:
        raise AuditError("spaCy non installato. Eseguire: python -m pip install -r tools/requirements-spacy.txt") from None
    try:
        nlp = spacy.load(name, exclude=["ner"])
    except (OSError, ImportError):
        raise AuditError("Modello non disponibile. Eseguire: python -m spacy download it_core_news_sm (o il modello scelto).") from None
    if nlp.lang != "it":
        raise AuditError("Serve un modello italiano spaCy.")
    return nlp


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Segnala possibili discordanze di genere nei campi it; nessuna modifica alle traduzioni.")
    parser.add_argument("inputs", nargs="*", type=Path, help="File o cartelle JSON; default: translated/chapters e translated/choices_ui.json")
    parser.add_argument("--model", default="it_core_news_sm", help="Modello spaCy italiano (default: it_core_news_sm)")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT, help="Report JSON (default: reports/gender_agreement.json)")
    parser.add_argument("--include-text", action="store_true", help="Include il testo SOLO nel file report (contiene spoiler)")
    parser.add_argument("--check-number", action="store_true", help="Controlla anche singolare/plurale")
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--fail-on-findings", action="store_true", help="Codice di uscita 1 se ci sono segnalazioni")
    return parser


def run(args: argparse.Namespace) -> int:
    if args.batch_size < 1:
        raise AuditError("batch-size deve essere positivo.")
    inputs = args.inputs or [ROOT / "translated" / "chapters", ROOT / "translated" / "choices_ui.json"]
    files = discover_files(inputs)
    output = args.report.resolve()
    # Non consentire un report sopra una traduzione, un file sorgente o un backup.
    protected = [ROOT / "raw", ROOT / "extracted", ROOT / "translated", ROOT / "tools", ROOT / "docs"]
    if output in files or any(p.resolve() == output or p.resolve() in output.parents for p in protected):
        raise AuditError("Scegliere per il report una cartella separata (per esempio reports).")
    stats: Counter = Counter()
    records = load_records(files, stats)
    nlp = load_model(args.model)
    findings = []
    stream = ((mask_controls(record.text), record) for record in records)
    for doc, record in nlp.pipe(stream, as_tuples=True, batch_size=args.batch_size):
        if not all(doc.has_annotation(attr) for attr in ("DEP", "POS", "MORPH")):
            raise AuditError("Il modello non fornisce dipendenze, POS e morfologia richieste.")
        findings.extend(check_doc(doc, record, args.include_text, args.check_number))
        stats["records_checked"] += 1
        if stats["records_checked"] % 5000 == 0:
            print(f"Analizzati {stats['records_checked']} campi; segnalazioni: {len(findings)}.", flush=True)
    import spacy

    report = {
        "schema_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "spacy_version": spacy.__version__,
        "model": {"name": args.model, "version": nlp.meta.get("version"), "lang": nlp.lang},
        "includes_text": args.include_text,
        "checks": ["Gender", "Number"] if args.check_number else ["Gender"],
        "summary": {**dict(stats), "findings": len(findings), "by_rule": dict(Counter(f["rule"] for f in findings))},
        "limitations": [
            "Analisi statistica: possibili falsi positivi e negativi; revisione umana necessaria.",
            "Controllati articoli e aggettivi attributivi, e aggettivi predicativi con soggetto esplicito.",
            "Saltati aggettivi con controllori coordinati, generi ambigui e soggetti sottintesi.",
            "Non verificati coreferenza tra battute, participi verbali o predicati nominali.",
            "Le forme invariabili non permettono sempre di determinare il genere.",
        ],
        "rules": RULE_LABELS,
        "findings": findings,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent, suffix=".tmp", delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(report, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        temporary.replace(output)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
    print(f"Completato: {stats['files']} file, {stats['records_checked']} campi, {len(findings)} segnalazioni.")
    print(f"Report: {display_path(output)}; testo incluso: {'si' if args.include_text else 'no'}.")
    return 1 if findings and args.fail_on_findings else 0


def main(argv: list[str] | None = None) -> int:
    args = make_parser().parse_args(argv)
    try:
        return run(args)
    except AuditError as exc:
        print(f"Errore: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Controllo interrotto.", file=sys.stderr)
        return 130
    except Exception as exc:
        # Le eccezioni spaCy possono contenere la frase: mai stampare il traceback.
        print(f"Controllo non completato ({type(exc).__name__}); nessun nuovo report completo garantito.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
