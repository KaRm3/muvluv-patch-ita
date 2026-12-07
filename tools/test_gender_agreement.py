"""Regressioni con frasi inventate: nessun testo della visual novel."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from spacy.tokens import Doc

from check_gender_agreement import (
    AuditError, Record, ROOT, check_doc, discover_files, load_model,
    load_records, main, mask_controls,
)
from collections import Counter


class AgreementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.nlp = load_model("it_core_news_sm")

    def annotated(self, words, heads, deps, pos, morphs, arc=""):
        doc = Doc(self.nlp.vocab, words=words, heads=heads, deps=deps, pos=pos, morphs=morphs)
        return doc, Record("synthetic.json", "entries[0].it", doc.text, arc, 0)

    def test_article_form_overrides_statistical_gender(self):
        doc, record = self.annotated(
            ["La", "gatto"], [1, 1], ["det", "ROOT"], ["DET", "NOUN"],
            ["Gender=Masc|Number=Sing", "Gender=Masc|Number=Sing"])
        found = check_doc(doc, record)
        self.assertEqual([(f["rule"], f["observed"]) for f in found], [("article_noun", ["Fem"])])

    def test_adjective_and_predicate(self):
        for words, heads, deps, pos in [
            (["gatto", "nera"], [0, 0], ["ROOT", "amod"], ["NOUN", "ADJ"]),
            (["gatto", "è", "stanca"], [2, 2, 2], ["nsubj", "cop", "ROOT"], ["NOUN", "AUX", "ADJ"]),
        ]:
            morphs = ["Gender=Masc|Number=Sing"] + ([""] if len(words) == 3 else []) + ["Gender=Fem|Number=Sing"]
            doc, record = self.annotated(words, heads, deps, pos, morphs)
            self.assertEqual(len(check_doc(doc, record)), 1)

    def test_possessive_agrees_with_object(self):
        doc, record = self.annotated(
            ["la", "suo", "casa"], [2, 2, 2], ["det", "det:poss", "ROOT"], ["DET", "DET", "NOUN"],
            ["Gender=Fem|Number=Sing", "Gender=Masc|Number=Sing|Poss=Yes", "Gender=Fem|Number=Sing"])
        self.assertEqual(len(check_doc(doc, record)), 1)

    def test_noun_predicate_has_independent_gender(self):
        doc, record = self.annotated(
            ["La", "vittima", "è", "un", "uomo"], [1, 4, 4, 4, 4],
            ["det", "nsubj", "cop", "det", "ROOT"], ["DET", "NOUN", "AUX", "DET", "NOUN"],
            ["Gender=Fem|Number=Sing", "Gender=Fem|Number=Sing", "", "Gender=Masc|Number=Sing", "Gender=Masc|Number=Sing"])
        self.assertFalse(check_doc(doc, record))

    def test_common_adjective_and_elided_article(self):
        doc, record = self.annotated(
            ["L'", "uomo", "felice"], [1, 1, 1], ["det", "ROOT", "amod"], ["DET", "NOUN", "ADJ"],
            ["Gender=Fem|Number=Sing", "Gender=Masc|Number=Sing", "Gender=Fem|Number=Sing"])
        self.assertFalse(check_doc(doc, record))

    def test_common_noun_is_disambiguated_by_article(self):
        doc, record = self.annotated(
            ["La", "pilota", "stanco"], [1, 1, 1], ["det", "ROOT", "amod"], ["DET", "NOUN", "ADJ"],
            ["Gender=Fem|Number=Sing", "Gender=Masc|Number=Sing", "Gender=Masc|Number=Sing"])
        self.assertEqual([f["rule"] for f in check_doc(doc, record)], ["adjective_noun"])

    def test_fixed_gender_noun_is_not_treated_as_profession(self):
        doc, record = self.annotated(
            ["il", "pista"], [1, 1], ["det", "ROOT"], ["DET", "NOUN"],
            ["Gender=Masc|Number=Sing", "Gender=Fem|Number=Sing"])
        self.assertEqual(len(check_doc(doc, record)), 1)

    def test_polite_pronoun_is_ambiguous(self):
        doc, record = self.annotated(
            ["Lei", "è", "stanco"], [2, 2, 2], ["nsubj", "cop", "ROOT"], ["PRON", "AUX", "ADJ"],
            ["Gender=Fem|Number=Sing", "", "Gender=Masc|Number=Sing"])
        self.assertFalse(check_doc(doc, record))

    def test_coordinated_subject_does_not_trigger_singular_comparison(self):
        doc, record = self.annotated(
            ["Luca", "e", "Anna", "sono", "stanchi"], [4, 2, 0, 4, 4],
            ["nsubj", "cc", "conj", "cop", "ROOT"], ["PROPN", "CCONJ", "PROPN", "AUX", "ADJ"],
            ["Gender=Masc|Number=Sing", "", "Gender=Fem|Number=Sing", "", "Gender=Masc|Number=Plur"])
        self.assertFalse(check_doc(doc, record, check_number=True))

    def test_arc_rule_and_ambiguous_surname(self):
        doc, record = self.annotated(
            ["Mikoto", "è", "stanco"], [2, 2, 2], ["nsubj", "cop", "ROOT"], ["PROPN", "AUX", "ADJ"],
            ["Gender=Masc|Number=Sing", "", "Gender=Masc|Number=Sing"], "Unlimited")
        self.assertEqual(len(check_doc(doc, record)), 1)
        self.assertFalse(check_doc(doc, Record(record.file, record.location, record.text, "Extra", 0)))
        self.assertFalse(check_doc(doc, Record(record.file, record.location, record.text, "", 0)))

    def test_masking_retains_offsets(self):
        text = "<C03>La casa bianco.\n\\AChiudi"
        masked = mask_controls(text)
        self.assertEqual(len(text), len(masked))
        self.assertEqual(masked.index("casa"), text.index("casa"))
        self.assertEqual(masked.count("\n"), text.count("\n"))
        self.assertNotIn("<C03>", masked)
        self.assertEqual(mask_controls("日本語|Casa rossa"), "    Casa rossa")

    def test_reports_hide_words_and_retain_positions(self):
        doc, record = self.annotated(
            ["casa", "bianco"], [0, 0], ["ROOT", "amod"], ["NOUN", "ADJ"],
            ["Gender=Fem|Number=Sing", "Gender=Masc|Number=Sing"])
        plain = check_doc(doc, record)
        self.assertNotIn("bianco", json.dumps(plain))
        self.assertNotIn("casa", json.dumps(plain))
        detailed = check_doc(doc, record, include_text=True)
        ref = detailed[0]["dependent"]
        self.assertEqual(record.text[ref["start"]:ref["end"]], "bianco")

    def test_number_is_opt_in(self):
        doc, record = self.annotated(
            ["i", "gatto"], [1, 1], ["det", "ROOT"], ["DET", "NOUN"],
            ["Gender=Masc|Number=Plur", "Gender=Masc|Number=Sing"])
        self.assertFalse(check_doc(doc, record))
        self.assertEqual(check_doc(doc, record, check_number=True)[0]["feature"], "Number")

    def test_json_inputs_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "chapter.json"
            data = {"meta": {"arc": "Extra"}, "entries": [
                {"idx": 0, "en": "synthetic", "it": "Casa rossa."},
                {"idx": 1, "en": " ", "it": ""},
            ], "mfc_translatable": [{"it": "日本語|Casa rossa"}]}
            path.write_text(json.dumps(data), encoding="utf-8")
            stats = Counter()
            records = load_records(discover_files([path]), stats)
            self.assertEqual(len(records), 2)
            self.assertEqual(stats["skipped_empty_or_untranslated"], 1)
            del data["entries"][0]["it"]
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(AuditError):
                load_records([path], Counter())
        with self.assertRaises(AuditError):
            discover_files([ROOT / "raw"])

    def test_cli_and_spoiler_free_console(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, report = Path(tmp) / "chapter.json", Path(tmp) / "report.json"
            path.write_text(json.dumps({"entries": [{"idx": 0, "en": "synthetic", "it": "Il ragazzo è stanca."}]}), encoding="utf-8")
            log = io.StringIO()
            before = path.read_bytes()
            with contextlib.redirect_stdout(log):
                code = main([str(path), "--report", str(report), "--include-text", "--fail-on-findings"])
            self.assertEqual(code, 1)
            self.assertNotIn("stanca", log.getvalue())
            self.assertTrue(json.loads(report.read_text(encoding="utf-8"))["findings"])
            self.assertEqual(before, path.read_bytes())

    def test_real_model_on_synthetic_sentences(self):
        incorrect = ["La gatto dorme.", "Il ragazzo è stanca.", "La ragazza è stanco.", "Una casa bianco."]
        correct = ["Il gatto nero dorme.", "La casa rossa è bella.", "Una persona gentile.",
                   "La mia casa è rossa.", "Il ragazzo e la ragazza sono felici.", "La vittima è un uomo."]
        for i, text in enumerate(incorrect):
            self.assertTrue(check_doc(self.nlp(text), Record("synthetic.json", f"incorrect[{i}]", text)), f"Caso negativo {i}")
        for i, text in enumerate(correct):
            self.assertFalse(check_doc(self.nlp(text), Record("synthetic.json", f"correct[{i}]", text)), f"Caso positivo {i}")


if __name__ == "__main__":
    unittest.main()
