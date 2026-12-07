import json
import mmap
import re
import struct
from collections import Counter
from pathlib import Path

MASK32 = 0xFFFFFFFF
RIO_KEY = 0x7E6B8CE2
WRAPPER_MAGIC = b"\x05\x6e\x03\x01\x00\x00"

WORK_DIR = Path(__file__).resolve().parent.parent
RAW_DRC = WORK_DIR / "raw" / "muvluv16.rio.drcruo1"
OUT_DIR = WORK_DIR / "extracted"
CHAPTERS_DIR = OUT_DIR / "chapters"
CHAPTERS_DIR.mkdir(parents=True, exist_ok=True)


def read_encrypted(data, pos: int, key: int = RIO_KEY):
    if pos + 8 > len(data):
        return None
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


def is_clean_utf16(raw: bytes) -> bool:
    if not raw or len(raw) % 2 != 0 or len(raw) > 16384:
        return False
    try:
        txt = raw.decode("utf-16le")
    except UnicodeDecodeError:
        return False
    for ch in txt:
        oc = ord(ch)
        if (oc < 0x20 and oc not in (0x01, 0x02, 0x03, 0x05, 0x0A)) or (0xD800 <= oc <= 0xF8FF):
            return False
    return True


def parse_nullterm_pool(blob: bytes, pool_start: int, char_count: int):
    pool = blob[pool_start : pool_start + char_count * 2]
    str_by_off = {}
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
            str_by_off[char_off] = txt
            ordered.append((char_off, txt))
        pos = end + 2

    bytecode = blob[: pool_start - 4]
    ptr_sig = b"\x01\x00\x00\x00\x02"
    pairs = []
    used = set()
    p = bytecode.find(ptr_sig)
    while p != -1 and p + 30 <= len(bytecode):
        flag = bytecode[p + 5]
        jp_off, p1a, p1b, en_off, p2a, p2b = struct.unpack_from("<IIIIII", bytecode, p + 6)
        if p1a == 0 and p1b == 0 and p2a == 0 and p2b == 0:
            if jp_off in str_by_off and en_off in str_by_off and jp_off != en_off:
                pairs.append(
                    {
                        "bc_off": p,
                        "flag": flag,
                        "jp_ptr_pos": p + 6,
                        "en_ptr_pos": p + 18,
                        "jp_off": jp_off,
                        "en_off": en_off,
                        "jp_raw": str_by_off[jp_off],
                        "en_raw": str_by_off[en_off],
                    }
                )
                used.add(jp_off)
                used.add(en_off)
                p = bytecode.find(ptr_sig, p + 30)
                continue
        p = bytecode.find(ptr_sig, p + 5)

    orphans = [(o, t) for o, t in ordered if o not in used]
    return ordered, pairs, orphans


def find_pool_by_pointers(blob: bytes):
    n = len(blob)
    if n < 64 or blob.find(b"\x01\x00\x00\x00\x02") < 0:
        return None
    if blob.count("「".encode("utf-16le")) < 5:
        return None

    candidates = []
    pos = blob.find(b"\x00\x00", 4, n - 32)
    while pos != -1:
        cc = struct.unpack_from("<I", blob, pos - 4)[0]
        pool_end = pos + cc * 2
        if 16 <= cc and pool_end <= n and blob[pool_end - 2 : pool_end] == b"\x00\x00":
            s1_end = pos + 2
            lim1 = min(pool_end, pos + 2048)
            while s1_end + 2 <= lim1 and blob[s1_end : s1_end + 2] != b"\x00\x00":
                s1_end += 2

            s2_start = pool_end - 4
            lim2 = max(pos + 2, pool_end - 2048)
            while s2_start >= lim2 and blob[s2_start : s2_start + 2] != b"\x00\x00":
                s2_start -= 2
            s2_start += 2

            if (
                s1_end > pos + 2
                and s2_start < pool_end - 2
                and is_clean_utf16(blob[pos + 2 : s1_end])
                and is_clean_utf16(blob[s2_start : pool_end - 2])
            ):
                candidates.append((pos, cc))
        pos = blob.find(b"\x00\x00", pos + 1, n - 32)

    best = None
    best_score = (-1, -1)
    for pos, cc in candidates:
        ordered, pairs, orphans = parse_nullterm_pool(blob, pos, cc)
        score = (len(pairs), -len(orphans))
        if len(pairs) > 0 and score > best_score:
            best_score = score
            best = (pos, cc, ordered, pairs, orphans)
    return best


def extract_mfc_unicode(blob: bytes) -> list[dict]:
    res = []
    marker = b"\xff\xfe\xff"
    pos = 0
    n = len(blob)
    while True:
        idx = blob.find(marker, pos)
        if idx < 0 or idx + 4 > n:
            break
        b = blob[idx + 3]
        if b < 0xFF:
            char_len = b
            start = idx + 4
        else:
            if idx + 6 > n:
                break
            w = struct.unpack_from("<H", blob, idx + 4)[0]
            if w == 0xFFFF:
                pos = idx + 3
                continue
            char_len = w
            start = idx + 6
        end = start + char_len * 2
        if 1 <= char_len <= 4096 and end <= n:
            try:
                text = blob[start:end].decode("utf-16le")
                printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
                if printable / len(text) >= 0.85:
                    res.append({"off": idx, "end": end, "len_chars": char_len, "text": text})
                    pos = end
                    continue
            except UnicodeDecodeError:
                pass
        pos = idx + 3
    return res


RE_CTRL_INLINE = re.compile(r"[\x00-\x09\x0b-\x1f]")
RE_CTRL_TOKEN = re.compile(r"<C([0-9A-F]{2})>")
RE_DIALOG = re.compile(r"\A【([^】]+)】「(.*)」\Z", re.DOTALL)


def split_line_lossless(raw: str) -> dict:
    """
    Scompone una stringa rUGP in componenti sicuri per LLM con round-trip 100% lossless:
    lead_ctrl + (【speaker】「body」 oppure body) + trail_ctrl
    Eventuali caratteri di controllo interni (<0x20 diversi da \\n) diventano <C03>, <C05>, ecc.
    """
    i = 0
    while i < len(raw) and ord(raw[i]) < 0x20:
        i += 1
    j = len(raw)
    while j > i and ord(raw[j - 1]) < 0x20:
        j -= 1

    lead = raw[:i]
    mid = raw[i:j]
    trail = raw[j:]

    m = RE_DIALOG.match(mid)
    if m:
        speaker = m.group(1)
        body = m.group(2)
        style = "dialogue"
    else:
        speaker = ""
        body = mid
        style = "narration"

    body_norm = RE_CTRL_INLINE.sub(lambda mo: f"<C{ord(mo.group(0)):02X}>", body)
    lead_hex = lead.encode("utf-16le").hex()
    trail_hex = trail.encode("utf-16le").hex()

    # Verifica lossless immediata
    rebuilt = reconstruct_line(style, speaker, body_norm, lead_hex, trail_hex)
    assert rebuilt == raw, f"Round-trip fallito: {raw!r} != {rebuilt!r}"

    return {
        "style": style,
        "speaker": speaker,
        "text": body_norm,
        "lead_hex": lead_hex,
        "trail_hex": trail_hex,
    }


def reconstruct_line(style: str, speaker: str, text_norm: str, lead_hex: str, trail_hex: str) -> str:
    lead = bytes.fromhex(lead_hex).decode("utf-16le") if lead_hex else ""
    trail = bytes.fromhex(trail_hex).decode("utf-16le") if trail_hex else ""
    body = RE_CTRL_TOKEN.sub(lambda mo: chr(int(mo.group(1), 16)), text_norm)
    if style == "dialogue":
        return f"{lead}【{speaker}】「{body}」{trail}"
    return f"{lead}{body}{trail}"


RE_ENGINE_FLAG = re.compile(r"^[A-Z0-9_]{3,}$")
RE_INTERNAL_ID = re.compile(r"^(CTxtStDlg_|OPTION_|END_|PROG_|SPECIFY_|TAIKEN_|PS3_|\\A$|[0-9０-９]+$)")


def is_translatable_mfc(text: str) -> bool:
    t = text.strip()
    if not t or len(t) <= 1:
        return False
    if RE_INTERNAL_ID.match(t) or RE_ENGINE_FLAG.match(t):
        return False
    if "\\|" in t:
        return True
    # Escludi nomi di cartelle/codici interni ASCII senza spazi se sembrano identificatori
    if re.match(r"^[A-Za-z0-9_.\-\\/:]+$", t) and " " not in t and len(t) > 12:
        return False
    return True


def sanitize_filename(title: str, idx: int) -> str:
    if "\\|" in title:
        en_part = title.split("\\|", 1)[1]
    else:
        en_part = title or f"chapter_{idx:03d}"
    clean = re.sub(r"[^A-Za-z0-9]+", "_", en_part).strip("_")
    return f"{idx:03d}_{clean[:48]}"


def detect_arc(title: str) -> str:
    low = title.lower()
    if "unlimited" in low or "アンリミテッド" in title:
        return "Unlimited"
    if "extra" in low or "エクストラ" in title:
        return "Extra"
    return "Unknown"


def main():
    for old in CHAPTERS_DIR.glob("*.json"):
        old.unlink()

    chapters_manifest = []
    ui_blocks = []
    total_pairs = 0
    total_orphans = 0
    orphan_bc_refs = 0
    en_ctrl_counter = Counter()
    speaker_counter = Counter()
    min_headroom = (999.0, "")

    with RAW_DRC.open("rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        pos = mm.find(WRAPPER_MAGIC)
        wrap_idx = 0
        chap_num = 0

        while pos != -1:
            tval = struct.unpack_from("<I", mm, pos + 6)[0]
            enc_off = pos + 10
            res = read_encrypted(mm, enc_off)
            if res is not None:
                plain, enc_end, low3 = res
                pool_res = find_pool_by_pointers(plain)

                if pool_res is not None:
                    chap_num += 1
                    pool_start, char_count, ordered, pairs, orphans = pool_res
                    bytecode = plain[: pool_start - 4]
                    mfc_all = extract_mfc_unicode(bytecode)
                    mfc_trans = [m for m in mfc_all if is_translatable_mfc(m["text"])]
                    titles = list(dict.fromkeys(m["text"] for m in mfc_all if "\\|" in m["text"]))
                    main_title = titles[0] if titles else ""
                    arc = detect_arc(main_title)

                    # Calcola spazio disponibile per l'italiano nel pool
                    en_total_chars = sum(len(pr["en_raw"]) + 1 for pr in pairs)
                    jp_total_chars = sum(len(pr["jp_raw"]) + 1 for pr in pairs)
                    orph_total_chars = sum(len(t) + 1 for _, t in orphans)
                    # Con JP ridotto al minimo (1 char + null = 2 char per riga) durante il repack
                    max_ita_chars = char_count - 1 - (len(pairs) * 2) - orph_total_chars
                    headroom_pct = ((max_ita_chars - en_total_chars) / max(en_total_chars, 1)) * 100.0
                    if headroom_pct < min_headroom[0]:
                        min_headroom = (headroom_pct, f"{chap_num:03d} {main_title}")

                    # Controlla se qualche orfano ha riferimenti numerici nel bytecode
                    orphan_entries = []
                    for o_off, o_txt in orphans:
                        bc_hit = bytecode.find(struct.pack("<I", o_off))
                        if bc_hit != -1:
                            orphan_bc_refs += 1
                        orphan_entries.append(
                            {
                                "char_off": o_off,
                                "bc_hit": bc_hit,
                                "text": o_txt,
                            }
                        )

                    # Costruisci le entry pulite per la traduzione LLM
                    entries = []
                    for i_p, pr in enumerate(pairs):
                        jp_p = split_line_lossless(pr["jp_raw"])
                        en_p = split_line_lossless(pr["en_raw"])
                        if en_p["speaker"]:
                            speaker_counter[en_p["speaker"]] += 1
                        for tok in RE_CTRL_TOKEN.findall(en_p["text"]):
                            en_ctrl_counter[f"<C{tok}>"] += 1
                        entries.append(
                            {
                                "idx": i_p,
                                "bc_off": pr["bc_off"],
                                "jp_ptr_pos": pr["jp_ptr_pos"],
                                "en_ptr_pos": pr["en_ptr_pos"],
                                "jp_off": pr["jp_off"],
                                "en_off": pr["en_off"],
                                "style": en_p["style"],
                                "speaker_jp": jp_p["speaker"],
                                "speaker_en": en_p["speaker"],
                                "jp": jp_p["text"],
                                "en": en_p["text"],
                                "en_lead_hex": en_p["lead_hex"],
                                "en_trail_hex": en_p["trail_hex"],
                                "jp_raw": pr["jp_raw"],
                                "en_raw": pr["en_raw"],
                            }
                        )

                    fname = sanitize_filename(main_title, chap_num) + ".json"
                    meta = {
                        "chapter_num": chap_num,
                        "filename": fname,
                        "arc": arc,
                        "title": main_title,
                        "all_titles": titles,
                        "wrap_idx": wrap_idx,
                        "wrap_off": pos,
                        "enc_off": enc_off,
                        "enc_len": enc_end - enc_off,
                        "low3": low3,
                        "tval": tval,
                        "plain_size": len(plain),
                        "pool_start": pool_start,
                        "char_count": char_count,
                        "pair_count": len(entries),
                        "orphan_count": len(orphan_entries),
                        "mfc_trans_count": len(mfc_trans),
                        "en_total_chars": en_total_chars,
                        "jp_total_chars": jp_total_chars,
                        "headroom_pct": round(headroom_pct, 1),
                    }

                    chap_obj = {
                        "meta": meta,
                        "mfc_translatable": mfc_trans,
                        "entries": entries,
                        "orphans": orphan_entries,
                    }
                    (CHAPTERS_DIR / fname).write_text(
                        json.dumps(chap_obj, ensure_ascii=False, indent=2), encoding="utf-8"
                    )
                    chapters_manifest.append(meta)
                    total_pairs += len(entries)
                    total_orphans += len(orphan_entries)
                else:
                    # Blocco non-capitolo: controlla se contiene stringhe UI traducibili
                    mfc_all = extract_mfc_unicode(plain)
                    mfc_trans = [m for m in mfc_all if is_translatable_mfc(m["text"])]
                    if mfc_trans:
                        ui_blocks.append(
                            {
                                "wrap_idx": wrap_idx,
                                "wrap_off": pos,
                                "enc_off": enc_off,
                                "enc_len": enc_end - enc_off,
                                "low3": low3,
                                "plain_size": len(plain),
                                "strings": mfc_trans,
                            }
                        )

            wrap_idx += 1
            pos = mm.find(WRAPPER_MAGIC, pos + 6)
        mm.close()

    (OUT_DIR / "manifest.json").write_text(
        json.dumps(chapters_manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (OUT_DIR / "choices_ui.json").write_text(
        json.dumps(
            {
                "chapter_mfc_count": sum(c["mfc_trans_count"] for c in chapters_manifest),
                "ui_blocks": ui_blocks,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    extra_ch = [c for c in chapters_manifest if c["arc"] == "Extra"]
    unlim_ch = [c for c in chapters_manifest if c["arc"] == "Unlimited"]
    unk_ch = [c for c in chapters_manifest if c["arc"] == "Unknown"]

    rep = []
    rep.append("=" * 82)
    rep.append("ESTRAZIONE INTEGRALE DEFINITIVA — MUV-LUV (drcruo1)")
    rep.append("=" * 82)
    rep.append(f"Capitoli estratti totali   : {len(chapters_manifest)} (Extra: {len(extra_ch)} | Unlimited: {len(unlim_ch)} | Altro: {len(unk_ch)})")
    rep.append(f"Totale battute (coppie)    : {total_pairs}")
    rep.append(f"  - Extra                  : {sum(c['pair_count'] for c in extra_ch)} battute")
    rep.append(f"  - Unlimited              : {sum(c['pair_count'] for c in unlim_ch)} battute")
    rep.append(f"Stringhe orfane residue    : {total_orphans} (di cui con hit numerico in bytecode: {orphan_bc_refs})")
    rep.append(f"Scelte/Titoli nei capitoli : {sum(c['mfc_trans_count'] for c in chapters_manifest)} stringhe MFC")
    rep.append(f"Blocchi UI extra con testo : {len(ui_blocks)} blocchi ({sum(len(u['strings']) for u in ui_blocks)} stringhe MFC)")
    rep.append(f"Margine minimo espansione  : +{min_headroom[0]:.1f}% (capitolo: {min_headroom[1]})")
    rep.append(f"Codici controllo interni EN: {dict(en_ctrl_counter.most_common())}")

    rep.append("\nTOP 30 PARLANTI (speaker_en):")
    for spk, cnt in speaker_counter.most_common(30):
        rep.append(f"  {cnt:>6}x  {spk}")

    rep.append("\nELENCO CAPITOLI + MARGINE SPAZIO ITALIANO:")
    for c in chapters_manifest:
        rep.append(
            f"  [{c['chapter_num']:03d}] {c['arc']:<9} | pairs={c['pair_count']:>5} "
            f"orph={c['orphan_count']:>2} mfc={c['mfc_trans_count']:>2} | "
            f"spazio ITA=+{c['headroom_pct']:>5.1f}% | {c['filename']}"
        )

    rep_path = OUT_DIR / "full_extraction_report.txt"
    rep_path.write_text("\n".join(rep), encoding="utf-8")
    print("\n".join(rep[:32]))
    print(f"\nReport completo: {rep_path}")
    print(f"Manifest JSON  : {OUT_DIR / 'manifest.json'}")
    print(f"Capitoli JSON  : {CHAPTERS_DIR}")


if __name__ == "__main__":
    main()
