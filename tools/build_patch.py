import argparse
import json
import mmap
import re
import shutil
import struct
from pathlib import Path

MASK32 = 0xFFFFFFFF
RIO_KEY = 0x7E6B8CE2

WORK_DIR = Path(__file__).resolve().parent.parent
RAW_DRC = WORK_DIR / "raw" / "muvluv16.rio.drcruo1"
EXT_CHAPTERS_DIR = WORK_DIR / "extracted" / "chapters"
TRANS_CHAPTERS_DIR = WORK_DIR / "translated" / "chapters"
OUT_DRC = WORK_DIR / "translated" / "muvluv16.rio.drcruo1"
EXT_UI = WORK_DIR / "extracted" / "choices_ui.json"
TRANS_UI = WORK_DIR / "translated" / "choices_ui.json"

RE_CTRL_TOKEN = re.compile(r"<C([0-9A-F]{2})>")


def read_encrypted(data, pos: int, key: int = RIO_KEY):
    u0, u1 = struct.unpack_from("<II", data, pos)
    size1 = (~(u0 ^ 0xC92E568B)) & MASK32
    size2 = (u1 ^ 0xC92E568F) >> 3
    low3 = (u1 ^ 0xC92E568F) & 7
    if size1 != size2 or size1 == 0 or size1 > 32_000_000:
        return None
    n_full, rem = divmod(size1, 0x20)
    needed = 8 + n_full * 0x22 + rem
    if pos + needed > len(data):
        return None
    cur = pos + 8
    out = bytearray(size1)
    dst = 0
    while dst < size1:
        checksum = 0
        portion = min(0x20, size1 - dst)
        chunk = data[cur : cur + portion]
        cur += portion
        for idx in range(portion):
            b = chunk[idx] ^ (key & 0xFF)
            out[dst] = b
            dst += 1
            checksum = (checksum + b * (portion - idx)) & 0xFFFF
            bit = (key >> 15) & 1
            key = (~(bit + key * 2 + 0xA3B376C9)) & MASK32
        if portion < 0x20:
            break
        if struct.unpack_from("<H", data, cur)[0] != checksum:
            return None
        cur += 2
    return bytes(out), cur, low3


def write_encrypted(plain: bytes, key: int = RIO_KEY, low3: int = 0) -> bytes:
    size1 = len(plain)
    u0 = ((~size1) & MASK32) ^ 0xC92E568B
    u1 = (((size1 << 3) | (low3 & 7)) & MASK32) ^ 0xC92E568F
    out = bytearray(struct.pack("<II", u0, u1))
    pos = 0
    while pos < size1:
        portion = min(0x20, size1 - pos)
        checksum = 0
        for idx in range(portion):
            b = plain[pos + idx]
            checksum = (checksum + b * (portion - idx)) & 0xFFFF
            out.append(b ^ (key & 0xFF))
            bit = (key >> 15) & 1
            key = (~(bit + key * 2 + 0xA3B376C9)) & MASK32
        if portion == 0x20:
            out.extend(struct.pack("<H", checksum))
        pos += portion
    return bytes(out)


def parse_pool_full(blob: bytes, pool_start: int, char_count: int):
    pool = blob[pool_start : pool_start + char_count * 2]
    ordered = []
    pos = 2 if pool[:2] == b"\x00\x00" else 0
    n = len(pool)
    while pos < n:
        end = pos
        while end + 2 <= n and pool[end : end + 2] != b"\x00\x00":
            end += 2
        if end > pos:
            txt = pool[pos:end].decode("utf-16le", errors="replace")
            char_off = pos // 2
            ordered.append((char_off, txt))
        pos = end + 2
    return ordered


def reconstruct_line(style: str, speaker: str, text_norm: str, lead_hex: str, trail_hex: str) -> str:
    lead = bytes.fromhex(lead_hex).decode("utf-16le") if lead_hex else ""
    trail = bytes.fromhex(trail_hex).decode("utf-16le") if trail_hex else ""
    body = RE_CTRL_TOKEN.sub(lambda mo: chr(int(mo.group(1), 16)), text_norm)
    if style == "dialogue":
        return f"{lead}【{speaker}】「{body}」{trail}"
    return f"{lead}{body}{trail}"


def validate_entry_tokens(en_text: str, it_text: str, idx: int, fname: str):
    en_toks = RE_CTRL_TOKEN.findall(en_text)
    it_toks = RE_CTRL_TOKEN.findall(it_text)
    if en_toks != it_toks:
        raise ValueError(
            f"[{fname} #{idx}] Token <CXX> non corrispondenti: EN={en_toks} vs IT={it_toks}"
        )
    if en_text.count("\n") != it_text.count("\n"):
        raise ValueError(f"[{fname} #{idx}] Ritorni a capo non corrispondenti")


def mfc_bounds(plain: bytes | bytearray, item: dict, fname: str, expected: str | None = None):
    off = item["off"]
    if plain[off : off + 3] != b"\xff\xfe\xff":
        raise ValueError(f"[{fname}] Marcatore MFC non valido @ {off}")
    first = plain[off + 3]
    if first < 0xFF:
        char_len = first
        text_start = off + 4
    else:
        char_len = struct.unpack_from("<H", plain, off + 4)[0]
        text_start = off + 6
    end = text_start + char_len * 2
    if char_len != item["len_chars"] or end != item["end"] or end > len(plain):
        raise ValueError(f"[{fname}] Dimensione MFC incoerente @ {off}")
    actual = plain[text_start:end].decode("utf-16le")
    want = item["text"] if expected is None else expected
    if actual != want:
        raise ValueError(f"[{fname}] Testo MFC diverso @ {off}")
    return text_start, char_len


def pad_mfc_text(text: str, char_len: int, fname: str) -> str:
    missing = char_len - len(text)
    if missing < 0:
        raise ValueError(f"[{fname}] Traduzione MFC troppo lunga: {len(text)} > {char_len}")
    if not missing:
        return text
    if text.endswith("\r\n"):
        return text[:-2] + (" " * missing) + "\r\n"
    if text.endswith("\n"):
        return text[:-1] + (" " * missing) + "\n"
    return text + (" " * missing)


def patch_mfc_strings(plain: bytearray, source_items: list, translated_items: list, fname: str) -> int:
    if len(source_items) != len(translated_items):
        raise ValueError(f"[{fname}] Numero di stringhe MFC diverso")
    translated_count = 0
    for i, (source, translated) in enumerate(zip(source_items, translated_items)):
        if source["off"] != translated["off"] or source["end"] != translated["end"] or source["text"] != translated["text"]:
            raise ValueError(f"[{fname}] Sequenza MFC diversa alla voce {i}")
        text_start, char_len = mfc_bounds(plain, source, fname)
        it_text = translated.get("it")
        if it_text is None:
            continue
        if not isinstance(it_text, str) or not it_text.strip():
            raise ValueError(f"[{fname}] Traduzione MFC vuota alla voce {i}")
        padded = pad_mfc_text(it_text, char_len, fname)
        encoded = padded.encode("utf-16le")
        if len(encoded) != char_len * 2:
            raise ValueError(f"[{fname}] Dimensione UTF-16 MFC errata alla voce {i}")
        plain[text_start : text_start + len(encoded)] = encoded
        translated_count += 1
    return translated_count


def repack_chapter(plain: bytes, meta: dict, ext_data: dict, trans_data: dict | None, fname: str) -> tuple[bytes, int, int]:
    if trans_data and (ext_data.get("orphans") or any("speaker_it" in e for e in trans_data.get("entries", []))):
        raise ValueError("Per stringhe extra e parlanti localizzati usare il builder Node tramite main().")
    pool_start = meta["pool_start"]
    char_count = meta["char_count"]
    target_pool_bytes = char_count * 2
    ordered = parse_pool_full(plain, pool_start, char_count)
    new_texts = {off: txt for off, txt in ordered}

    trans_by_idx = {}
    if trans_data:
        for item in trans_data.get("entries", []):
            if "idx" in item and "it" in item and item["it"] is not None:
                trans_by_idx[item["idx"]] = item["it"]

    translated_count = 0
    for entry in ext_data["entries"]:
        idx = entry["idx"]
        it_body = trans_by_idx.get(idx)
        if not entry["en"].strip():
            if it_body is not None and str(it_body).strip():
                raise ValueError(f"[{fname} #{idx}] Testo inserito in una riga di controllo vuota")
            continue
        if it_body is None or not str(it_body).strip():
            raise ValueError(f"[{fname} #{idx}] Traduzione mancante")
        it_body = str(it_body)
        validate_entry_tokens(entry["en"], it_body, idx, fname)
        new_texts[entry["en_off"]] = reconstruct_line(
            style=entry["style"],
            speaker=entry["speaker_en"],
            text_norm=it_body,
            lead_hex=entry["en_lead_hex"],
            trail_hex=entry["en_trail_hex"],
        )
        translated_count += 1

    # Calcola dimensione del nuovo pool; se supera target_pool_bytes, accorcia le stringhe JP
    def build_pool_bytes(texts_map: dict[int, str]) -> bytearray:
        buf = bytearray(b"\x00\x00")
        for old_off, _ in ordered:
            buf.extend(texts_map[old_off].encode("utf-16le"))
            buf.extend(b"\x00\x00")
        return buf

    new_pool = build_pool_bytes(new_texts)
    if len(new_pool) > target_pool_bytes:
        for entry in reversed(ext_data["entries"]):
            if len(new_pool) <= target_pool_bytes:
                break
            jp_off = entry["jp_off"]
            cur_jp = new_texts[jp_off]
            trimmed = "\x01" if cur_jp.endswith("\x01") else ""
            if len(trimmed) < len(cur_jp):
                new_texts[jp_off] = trimmed
                new_pool = build_pool_bytes(new_texts)

    if len(new_pool) > target_pool_bytes:
        raise RuntimeError(
            f"[{fname}] Pool troppo grande anche dopo aver compattato il JP: "
            f"{len(new_pool)} > {target_pool_bytes} byte"
        )

    pad_bytes = target_pool_bytes - len(new_pool)
    new_pool.extend(b"\x00" * pad_bytes)

    # Mappa vecchi offset (in caratteri UTF-16) -> nuovi offset
    old_to_new_off = {}
    cur_char_off = 1  # dopo il \x00\x00 iniziale
    for old_off, _ in ordered:
        old_to_new_off[old_off] = cur_char_off
        cur_char_off += len(new_texts[old_off]) + 1

    patched_plain = bytearray(plain)
    for entry in ext_data["entries"]:
        new_jp_off = old_to_new_off[entry["jp_off"]]
        new_en_off = old_to_new_off[entry["en_off"]]
        struct.pack_into("<I", patched_plain, entry["jp_ptr_pos"], new_jp_off)
        struct.pack_into("<I", patched_plain, entry["en_ptr_pos"], new_en_off)

    patched_plain[pool_start : pool_start + target_pool_bytes] = new_pool
    mfc_count = patch_mfc_strings(
        patched_plain,
        ext_data.get("mfc_translatable", []),
        (trans_data or {}).get("mfc_translatable", []),
        fname,
    )
    return bytes(patched_plain), translated_count, mfc_count


def _legacy_main():
    parser = argparse.ArgumentParser(description="Ricostruisce muvluv16.rio.drcruo1 dai JSON tradotti.")
    parser.add_argument(
        "--chapters",
        nargs="*",
        help="Filtro opzionale sui nomi o prefissi dei file capitolo (es. 001 002 003).",
    )
    args = parser.parse_args()

    if not RAW_DRC.exists():
        raise FileNotFoundError(f"Archivio base non trovato: {RAW_DRC}")
    manifest_path = WORK_DIR / "extracted" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    ext_ui = json.loads(EXT_UI.read_text(encoding="utf-8"))
    trans_ui = json.loads(TRANS_UI.read_text(encoding="utf-8"))
    if len(ext_ui.get("ui_blocks", [])) != len(trans_ui.get("ui_blocks", [])):
        raise ValueError("Numero di blocchi UI diverso")

    filters = [f.lower() for f in args.chapters] if args.chapters else None
    patches_to_write = []
    total_translated_lines = 0
    total_chapter_mfc = 0
    total_ui_mfc = 0
    patched_chapters = 0

    with RAW_DRC.open("rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        for meta in manifest:
            fname = meta["filename"]
            if filters and not any(fl in fname.lower() for fl in filters):
                continue

            trans_path = TRANS_CHAPTERS_DIR / fname
            if not trans_path.exists():
                continue

            ext_path = EXT_CHAPTERS_DIR / fname
            ext_data = json.loads(ext_path.read_text(encoding="utf-8"))
            trans_data = json.loads(trans_path.read_text(encoding="utf-8"))

            enc_off = meta["enc_off"]
            res = read_encrypted(mm, enc_off)
            if res is None:
                raise RuntimeError(f"[{fname}] Impossibile decifrare il blocco @ {enc_off:#x}")
            plain, enc_end, low3 = res
            orig_enc_len = enc_end - enc_off

            patched_plain, t_count, mfc_count = repack_chapter(plain, meta, ext_data, trans_data, fname)
            patched_enc = write_encrypted(patched_plain, RIO_KEY, low3=low3)
            if len(patched_enc) != orig_enc_len:
                raise RuntimeError(
                    f"[{fname}] Lunghezza blocco cifrato cambiata: {len(patched_enc)} != {orig_enc_len}"
                )

            patches_to_write.append((enc_off, patched_enc))
            total_translated_lines += t_count
            total_chapter_mfc += mfc_count
            patched_chapters += 1
            print(f"  OK {fname}: {t_count} battute, {mfc_count} stringhe MFC")

        for i, source_block in enumerate(ext_ui.get("ui_blocks", [])):
            trans_block = trans_ui["ui_blocks"][i]
            if source_block["wrap_idx"] != trans_block["wrap_idx"] or source_block["enc_off"] != trans_block["enc_off"]:
                raise ValueError(f"Blocco UI disallineato #{i}")
            res = read_encrypted(mm, source_block["enc_off"])
            if res is None:
                raise RuntimeError(f"[UI {source_block['wrap_idx']}] Impossibile decifrare il blocco")
            plain, enc_end, low3 = res
            if enc_end - source_block["enc_off"] != source_block["enc_len"]:
                raise RuntimeError(f"[UI {source_block['wrap_idx']}] Lunghezza blocco cifrato diversa")
            patched_plain = bytearray(plain)
            total_ui_mfc += patch_mfc_strings(
                patched_plain,
                source_block["strings"],
                trans_block["strings"],
                f"UI blocco {source_block['wrap_idx']}",
            )
            patched_enc = write_encrypted(bytes(patched_plain), RIO_KEY, low3=low3)
            if len(patched_enc) != source_block["enc_len"]:
                raise RuntimeError(f"[UI {source_block['wrap_idx']}] Lunghezza blocco cifrato cambiata")
            patches_to_write.append((source_block["enc_off"], patched_enc))

        mm.close()

    OUT_DRC.parent.mkdir(parents=True, exist_ok=True)
    print(f"\nCopia archivio base in {OUT_DRC}...")
    shutil.copyfile(RAW_DRC, OUT_DRC)

    with OUT_DRC.open("r+b") as wf:
        for enc_off, patched_enc in patches_to_write:
            wf.seek(enc_off)
            wf.write(patched_enc)

    print(
        f"Completato: {patched_chapters} capitoli patchati, "
        f"{total_translated_lines} battute italiane, {total_chapter_mfc} stringhe di scelta/titolo e "
        f"{total_ui_mfc} stringhe di interfaccia iniettate in {OUT_DRC}."
    )


def main():
    """Usa il builder condiviso, con verifica dei riferimenti aggiuntivi."""
    import subprocess
    import sys

    node = shutil.which("node")
    if not node:
        raise SystemExit("Node.js richiesto per la build. Installarlo e rieseguire lo script.")
    result = subprocess.run(
        [node, str(Path(__file__).with_suffix(".mjs")), *sys.argv[1:]],
        cwd=WORK_DIR,
        check=False,
    )
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
