import json
from pathlib import Path

ROOT = Path(r"C:\ProgettiVNS\muvluv_patch_ita")
OUT_DIR = ROOT / "work" / "scenes_to_fix"

SCENES = [
    ("01_045_Extra_Ayamine.json", "translated/chapters/045_Extra_11_16_Fri.json", 620, 900),
    ("02_048_Extra_Miki.json", "translated/chapters/048_Extra_11_19_Mon.json", 230, 440),
    ("03_050_Extra_Chizuru.json", "translated/chapters/050_Extra_11_17_Sat.json", 1120, 1340),
    ("04_057_Extra_Marimo.json", "translated/chapters/057_Extra_12_19_Wed.json", 660, 960),
    ("05_062_Extra_Sumika.json", "translated/chapters/062_Extra_Epilogue.json", 110, 400),
    ("06_063_Extra_Meiya.json", "translated/chapters/063_Extra_Epilogue.json", 410, 770),
    ("07_098_Unlimited_Kei.json", "translated/chapters/098_Unlimited_12_24_Mon.json", 3890, 4370),
    ("08_098_Unlimited_Miki.json", "translated/chapters/098_Unlimited_12_24_Mon.json", 4930, 5410),
    ("09_098_Unlimited_Mikoto.json", "translated/chapters/098_Unlimited_12_24_Mon.json", 5960, 6390),
]


def load_chapter(rel_file: str):
    trans_path = ROOT / rel_file
    fname = Path(rel_file).name
    ext_path = ROOT / "extracted" / "chapters" / fname

    trans_data = json.loads(trans_path.read_text(encoding="utf-8"))
    ext_by_idx = {}
    ext_meta = {}
    if ext_path.exists():
        ext_data = json.loads(ext_path.read_text(encoding="utf-8"))
        ext_by_idx = {e.get("idx", i): e for i, e in enumerate(ext_data.get("entries", []))}
        ext_meta = ext_data.get("meta", {})

    arc = (trans_data.get("meta") or ext_meta).get("arc", "unknown")
    return trans_data.get("entries", []), ext_by_idx, arc


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cache = {}

    for out_name, rel_file, start_idx, end_idx in SCENES:
        if rel_file not in cache:
            cache[rel_file] = load_chapter(rel_file)
        entries, ext_by_idx, arc = cache[rel_file]

        items = []
        for pos, e in enumerate(entries):
            idx = int(e.get("idx", pos))
            if start_idx <= idx <= end_idx:
                ext_e = ext_by_idx.get(idx, {})
                items.append(
                    {
                        "idx": idx,
                        "style": e.get("style", ext_e.get("style", "")),
                        "speaker_en": e.get("speaker_en", ext_e.get("speaker_en", "")),
                        "jp": e.get("jp", ext_e.get("jp", "")),
                        "en": e.get("en", ext_e.get("en", "")),
                        "it": e.get("it", ""),
                    }
                )

        payload = {
            "file": rel_file,
            "arc": arc,
            "start_idx": start_idx,
            "end_idx": end_idx,
            "count": len(items),
            "items": items,
        }
        out_path = OUT_DIR / out_name
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"OK {out_name}: {len(items)} battute ({start_idx}-{end_idx})")

    print(f"\nFile salvati in: {OUT_DIR}")


if __name__ == "__main__":
    main()