"""Controlla le stringhe MFC escluse dall'estrazione: solo riferimenti nei log."""
import hashlib
import json
import mmap
from pathlib import Path
import re

from extract_all_for_translation import read_encrypted, extract_mfc_unicode


def main():
    root = Path(__file__).resolve().parents[1]
    read = lambda p: json.loads((root / p).read_text(encoding="utf-8"))
    blocks = []
    for meta in read("extracted/manifest.json"):
        data = read("extracted/chapters/" + meta["filename"])
        blocks.append((meta["enc_off"], meta["pool_start"] - 4, {s["off"] for s in data["mfc_translatable"]}))
    for block in read("extracted/choices_ui.json")["ui_blocks"]:
        blocks.append((block["enc_off"], block["plain_size"], {s["off"] for s in block["strings"]}))
    internal = re.compile(r"^(?:OPENING_|LOOK_|XBOX360_|END_|H_[AB]_|MOV_SHOW_|CTxtStDlg_|OPTION_|TAIKEN_|PROG_)[A-Za-z0-9_]+$")
    identifiers, unexpected = [], []
    with (root / "raw/muvluv16.rio.drcruo1").open("rb") as handle:
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for block_number, (offset, end, known) in enumerate(blocks):
                result = read_encrypted(mm, offset)
                if result is None:
                    raise ValueError(f"Blocco non decifrabile: {block_number}")
                plain, _, _ = result
                for item in extract_mfc_unicode(plain[:end]):
                    if item["off"] in known or not re.search(r"[A-Za-z]{2}", item["text"]):
                        continue
                    ref = {"block": block_number, "off": item["off"], "text_sha256": hashlib.sha256(item["text"].encode()).hexdigest()}
                    (identifiers if internal.fullmatch(item["text"]) else unexpected).append(ref)
    summary = {"blocks_scanned": len(blocks), "internal_identifiers": len(identifiers), "unexpected": len(unexpected)}
    report = root / "reports/unlisted_mfc_audit.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps({"summary": summary, "internal_identifiers": identifiers, "unexpected": unexpected}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    return 1 if unexpected else 0


if __name__ == "__main__":
    raise SystemExit(main())
