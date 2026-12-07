import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

DEFAULT_ROOT = Path(r"C:\ProgettiVNS\muvluv_patch_ita")
DEFAULT_GAME_DRC = Path(r"C:\gamesfiles\Visual Novels\Muv-Luv\muvluv16.rio.drcruo1")
RE_CTRL_TOKEN = re.compile(r"<C([0-9A-F]{2})>")
FORBIDDEN_WRAPPERS = ("【", "】", "「", "」")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_line(en_text: str, new_it: str, rel_file: str, idx: int, strict_newlines: bool = True):
    if not isinstance(new_it, str) or not new_it.strip():
        raise ValueError(f"[{rel_file} #{idx}] Traduzione vuota o non valida.")

    for ch in FORBIDDEN_WRAPPERS:
        if ch in new_it:
            raise ValueError(f"[{rel_file} #{idx}] Trovato delimitatore vietato '{ch}' nel campo 'it'.")

    en_toks = RE_CTRL_TOKEN.findall(en_text)
    it_toks = RE_CTRL_TOKEN.findall(new_it)
    if en_toks != it_toks:
        raise ValueError(
            f"[{rel_file} #{idx}] Token <CXX> non corrispondenti: EN={en_toks} vs IT={it_toks}"
        )

    if strict_newlines and en_text.count("\n") != new_it.count("\n"):
        raise ValueError(
            f"[{rel_file} #{idx}] Numero di '\\n' diverso da EN "
            f"(EN={en_text.count(chr(10))} vs IT={new_it.count(chr(10))}). "
            "Usa --allow-newline-diff se intenzionale."
        )


def main():
    parser = argparse.ArgumentParser(
        description="Applica correzioni validate a translated/chapters/*.json e opzionalmente rigenera la patch."
    )
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument(
        "--fixes",
        type=Path,
        default=None,
        help="File JSON delle correzioni (default: <root>/work/audit_fixes.json).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Valida e mostra le modifiche senza scrivere file.")
    parser.add_argument("--allow-newline-diff", action="store_true", help="Permette differenze nel conteggio di \\n.")
    parser.add_argument("--ignore-hash", action="store_true", help="Ignora eventuale expected_it_sha256.")
    parser.add_argument("--rebuild", action="store_true", help="Lancia tools/build_patch.py al termine.")
    parser.add_argument("--deploy", action="store_true", help="Copia muvluv16.rio.drcruo1 nella cartella del gioco.")
    parser.add_argument("--game-drc", type=Path, default=DEFAULT_GAME_DRC)
    args = parser.parse_args()

    root = args.root.resolve()
    fixes_path = args.fixes or (root / "work" / "audit_fixes.json")
    if not fixes_path.exists():
        raise FileNotFoundError(f"File delle correzioni non trovato: {fixes_path}")

    raw_fixes = json.loads(fixes_path.read_text(encoding="utf-8"))
    fixes_list = raw_fixes.get("fixes", raw_fixes) if isinstance(raw_fixes, dict) else raw_fixes
    if not isinstance(fixes_list, list):
        raise ValueError("audit_fixes.json deve contenere una lista o un oggetto con chiave 'fixes'.")

    fixes_by_file: dict[str, list[dict]] = defaultdict(list)
    for item in fixes_list:
        rel_file = item["file"].replace("\\", "/")
        fixes_by_file[rel_file].append(item)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = root / "work" / f"backup_before_audit_fixes_{timestamp}"

    total_applied = 0
    touched_files = 0

    for rel_file, chapter_fixes in sorted(fixes_by_file.items()):
        trans_path = root / rel_file
        fname = Path(rel_file).name
        ext_path = root / "extracted" / "chapters" / fname

        if not trans_path.exists():
            raise FileNotFoundError(f"File capitolo non trovato: {trans_path}")

        trans_data = json.loads(trans_path.read_text(encoding="utf-8"))
        entries = trans_data.get("entries", [])
        by_idx = {e.get("idx", i): e for i, e in enumerate(entries)}

        ext_by_idx = {}
        if ext_path.exists():
            ext_data = json.loads(ext_path.read_text(encoding="utf-8"))
            ext_by_idx = {e.get("idx", i): e for i, e in enumerate(ext_data.get("entries", []))}

        chapter_changes = 0
        for fix in chapter_fixes:
            idx = int(fix["idx"])
            new_it = fix["it"]
            if idx not in by_idx:
                raise KeyError(f"[{rel_file}] idx={idx} non trovato.")

            entry = by_idx[idx]
            old_it = entry.get("it", "")
            en_text = entry.get("en", ext_by_idx.get(idx, {}).get("en", ""))

            expected_sha = fix.get("expected_it_sha256")
            if expected_sha and not args.ignore_hash:
                cur_sha = sha256_text(old_it)
                if cur_sha != expected_sha:
                    raise ValueError(
                        f"[{rel_file} #{idx}] Hash corrente diverso da expected_it_sha256 "
                        f"({cur_sha} != {expected_sha})."
                    )

            validate_line(
                en_text=en_text,
                new_it=new_it,
                rel_file=rel_file,
                idx=idx,
                strict_newlines=not args.allow_newline_diff,
            )

            if old_it != new_it:
                print(f"[{fname} #{idx}]")
                print(f"  OLD: {old_it}")
                print(f"  NEW: {new_it}")
                if not args.dry_run:
                    entry["it"] = new_it
                chapter_changes += 1
                total_applied += 1

        if chapter_changes > 0:
            touched_files += 1
            if not args.dry_run:
                backup_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(trans_path, backup_dir / fname)
                trans_path.write_text(
                    json.dumps(trans_data, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )

    mode = "DRY-RUN" if args.dry_run else "APPLICATO"
    print(f"\n[{mode}] {total_applied} battute aggiornate in {touched_files} capitoli.")
    if not args.dry_run and touched_files > 0:
        print(f"Backup salvato in: {backup_dir}")

    if args.rebuild and not args.dry_run:
        build_script = root / "tools" / "build_patch.py"
        print(f"\nAvvio rebuild: {build_script}")
        subprocess.run([sys.executable, str(build_script)], check=True)

        if args.deploy:
            out_drc = root / "translated" / "muvluv16.rio.drcruo1"
            shutil.copy2(out_drc, args.game_drc)
            print(f"Archivio copiato in: {args.game_drc}")


if __name__ == "__main__":
    main()