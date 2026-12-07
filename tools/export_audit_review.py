import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path

DEFAULT_ROOT = Path(r"C:\ProgettiVNS\muvluv_patch_ita")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def index_entries(data: dict) -> tuple[dict[int, dict], list[dict]]:
    entries = data.get("entries", [])
    by_idx = {}
    for pos, item in enumerate(entries):
        idx = item.get("idx", pos)
        by_idx[idx] = item
    return by_idx, entries


def main():
    parser = argparse.ArgumentParser(
        description="Estrae le battute segnalate da fidelity_nongraphic_audit.json con contesto."
    )
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="Cartella radice del progetto.")
    parser.add_argument(
        "--audit",
        type=Path,
        default=None,
        help="Percorso a fidelity_nongraphic_audit.json (default: <root>/fidelity_nongraphic_audit.json).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="File JSON di output (default: <root>/work/audit_review_bundle.json).",
    )
    parser.add_argument("--context", type=int, default=2, help="Numero di battute di contesto prima/dopo.")
    args = parser.parse_args()

    root = args.root.resolve()
    audit_path = args.audit or (root / "fidelity_nongraphic_audit.json")
    out_path = args.out or (root / "work" / "audit_review_bundle.json")

    if not audit_path.exists():
        raise FileNotFoundError(f"Audit JSON non trovato: {audit_path}")

    audit = json.loads(audit_path.read_text(encoding="utf-8"))

    # Raccoglie sia confirmed_samples sia candidates, evitando duplicati (file, idx)
    targets_by_file: dict[str, list[dict]] = defaultdict(list)
    seen: set[tuple[str, int]] = set()

    for bucket in ("confirmed_samples", "candidates"):
        for item in audit.get(bucket, []):
            rel_file = item["file"].replace("\\", "/")
            idx = int(item["idx"])
            key = (rel_file, idx)
            if key in seen:
                continue
            seen.add(key)
            targets_by_file[rel_file].append(
                {
                    "bucket": bucket,
                    "idx": idx,
                    "status": item.get("status"),
                    "reason": item.get("reason"),
                    "length_ratio": item.get("length_ratio"),
                    "source_sha256": item.get("source_sha256"),
                    "translation_sha256": item.get("translation_sha256"),
                }
            )

    bundle_chapters = []
    total_exported = 0
    hash_mismatches = 0

    for rel_file in sorted(targets_by_file.keys()):
        trans_path = root / rel_file
        fname = Path(rel_file).name
        ext_path = root / "extracted" / "chapters" / fname

        if not trans_path.exists():
            raise FileNotFoundError(f"Capitolo tradotto non trovato: {trans_path}")

        trans_data = json.loads(trans_path.read_text(encoding="utf-8"))
        trans_by_idx, trans_entries = index_entries(trans_data)

        ext_by_idx = {}
        ext_meta = {}
        if ext_path.exists():
            ext_data = json.loads(ext_path.read_text(encoding="utf-8"))
            ext_by_idx, _ = index_entries(ext_data)
            ext_meta = ext_data.get("meta", {})

        meta = trans_data.get("meta") or ext_meta
        arc = meta.get("arc", "unknown")

        # Mappa idx -> posizione nella lista per estrarre il contesto adiacente
        pos_by_idx = {e.get("idx", i): i for i, e in enumerate(trans_entries)}

        items_out = []
        for t in sorted(targets_by_file[rel_file], key=lambda x: x["idx"]):
            idx = t["idx"]
            t_entry = trans_by_idx.get(idx)
            e_entry = ext_by_idx.get(idx, {})
            if t_entry is None:
                raise KeyError(f"[{rel_file}] idx={idx} non trovato in entries.")

            jp = t_entry.get("jp", e_entry.get("jp", ""))
            en = t_entry.get("en", e_entry.get("en", ""))
            it = t_entry.get("it", "")
            style = t_entry.get("style", e_entry.get("style", ""))
            speaker_en = t_entry.get("speaker_en", e_entry.get("speaker_en", ""))
            speaker_jp = t_entry.get("speaker_jp", e_entry.get("speaker_jp", ""))

            # Verifica hash non bloccante
            en_sha = sha256_text(en)
            jp_sha = sha256_text(jp)
            it_sha = sha256_text(it)
            src_hash_ok = (
                t["source_sha256"] in (None, en_sha, jp_sha)
            )
            tr_hash_ok = (
                t["translation_sha256"] in (None, it_sha)
            )
            if not (src_hash_ok and tr_hash_ok):
                hash_mismatches += 1

            pos = pos_by_idx[idx]
            ctx_before = []
            for p in range(max(0, pos - args.context), pos):
                ce = trans_entries[p]
                c_idx = ce.get("idx", p)
                c_ext = ext_by_idx.get(c_idx, {})
                ctx_before.append(
                    {
                        "idx": c_idx,
                        "speaker_en": ce.get("speaker_en", c_ext.get("speaker_en", "")),
                        "en": ce.get("en", c_ext.get("en", "")),
                        "it": ce.get("it", ""),
                    }
                )

            ctx_after = []
            for p in range(pos + 1, min(len(trans_entries), pos + 1 + args.context)):
                ce = trans_entries[p]
                c_idx = ce.get("idx", p)
                c_ext = ext_by_idx.get(c_idx, {})
                ctx_after.append(
                    {
                        "idx": c_idx,
                        "speaker_en": ce.get("speaker_en", c_ext.get("speaker_en", "")),
                        "en": ce.get("en", c_ext.get("en", "")),
                        "it": ce.get("it", ""),
                    }
                )

            items_out.append(
                {
                    "idx": idx,
                    "bucket": t["bucket"],
                    "status": t["status"],
                    "reason": t["reason"],
                    "length_ratio": t["length_ratio"],
                    "style": style,
                    "speaker_en": speaker_en,
                    "speaker_jp": speaker_jp,
                    "jp": jp,
                    "en": en,
                    "it": it,
                    "it_sha256": it_sha,
                    "hash_check_ok": src_hash_ok and tr_hash_ok,
                    "context_before": ctx_before,
                    "context_after": ctx_after,
                }
            )
            total_exported += 1

        bundle_chapters.append(
            {
                "file": rel_file,
                "arc": arc,
                "count": len(items_out),
                "items": items_out,
            }
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    result = {
        "schema_version": 1,
        "source_audit": str(audit_path.name),
        "chapters_count": len(bundle_chapters),
        "total_items": total_exported,
        "hash_mismatches": hash_mismatches,
        "chapters": bundle_chapters,
    }
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        f"Esportate {total_exported} voci da {len(bundle_chapters)} capitoli in: {out_path}"
    )
    if hash_mismatches:
        print(f"Nota: {hash_mismatches} voci hanno un hash diverso (verifica encoding/normalizzazione dell'audit).")


if __name__ == "__main__":
    main()