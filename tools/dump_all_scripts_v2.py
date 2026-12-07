import hashlib
import json
import mmap
import struct
from collections import Counter
from pathlib import Path

MASK32 = 0xFFFFFFFF
RIO_KEY = 0x7E6B8CE2
WRAPPER_MAGIC = b"\x05\x6e\x03\x01\x00\x00"
SEP = b"\x01\x00\x00\x00"

WORK_DIR = Path(r"C:\ProgettiVNS\muvluv_patch_ita")
RAW_DIR = WORK_DIR / "raw"
OUT_DIR = WORK_DIR / "extracted"
SCRIPTS_DIR = OUT_DIR / "scripts_drcruo1"
SCRIPTS_DIR.mkdir(parents=True, exist_ok=True)


def read_encrypted_safe(data, pos: int, key: int = RIO_KEY):
    if pos + 8 > len(data):
        return None
    u0, u1 = struct.unpack_from("<II", data, pos)
    size1 = (~(u0 ^ 0xC92E568B)) & MASK32
    size2 = (u1 ^ 0xC92E568F) >> 3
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
        chunk_sum = struct.unpack_from("<H", data, cur)[0]
        cur += 2
        if chunk_sum != checksum:
            return None
    return bytes(out), cur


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
                    res.append({"off": idx, "end": end, "text": text})
                    pos = end
                    continue
            except UnicodeDecodeError:
                pass
        pos = idx + 3
    return res


def is_plausible_utf16_str(raw: bytes) -> bool:
    if not raw or len(raw) % 2 != 0 or len(raw) > 16384:
        return False
    try:
        txt = raw.decode("utf-16le")
    except UnicodeDecodeError:
        return False
    bad = 0
    for c in txt:
        oc = ord(c)
        if (oc < 0x20 and oc not in (0x00, 0x02, 0x03, 0x05, 0x0A)) or (0xD800 <= oc <= 0xF8FF):
            bad += 1
    return bad == 0 and txt.count("\x00") <= 2


def find_exact_pool(blob: bytes) -> tuple[int, int] | None:
    """
    Trova (pool_start, char_count) esatti indipendentemente dai byte che precedono char_count:
    [u32 char_count][00 00][stringhe UTF-16LE separate da 01 00 00 00]
    con pool_end == pool_start + char_count * 2.
    """
    n = len(blob)
    if n < 64:
        return None

    # 1. Trova i candidati pool_end dal fondo del blocco (ultimi SEP preceduti da UTF-16LE valido)
    end_candidates = []
    search_end = n
    for _ in range(80):
        p = blob.rfind(SEP, 0, search_end)
        if p < 64:
            break
        prev_u16 = struct.unpack_from("<H", blob, p - 2)[0]
        if prev_u16 != 0 and (0x20 <= prev_u16 <= 0xFFFD or prev_u16 in (0x03, 0x0A)):
            end_candidates.append(p + 4)
            if len(end_candidates) >= 10:
                break
        search_end = p

    for pool_end in end_candidates:
        # 2. Cammina a ritroso da pool_end per stimare dove inizia il pool e contare le stringhe
        cur = pool_end - 4
        valid_count = 0
        while cur > 64:
            prev = blob.rfind(SEP, 0, cur)
            if prev < 0:
                break
            seg = blob[prev + 4 : cur]
            if seg and not is_plausible_utf16_str(seg):
                break
            valid_count += 1
            cur = prev

        if valid_count < 2:
            continue

        # 3. Cerca esattamente [char_count:u32][00 00] a ritroso da `cur`
        # Prima nella finestra ravvicinata (8 KB), poi sull'intero prefisso se necessario
        for search_min in (max(4, cur - 8192), 4):
            pos = min(pool_end - 6, cur + 4)
            while pos >= search_min:
                p0 = blob.rfind(b"\x00\x00", search_min, pos + 2)
                if p0 < search_min:
                    break
                diff = pool_end - p0
                if diff >= 12 and diff % 2 == 0:
                    expected_cc = diff // 2
                    actual_cc = struct.unpack_from("<I", blob, p0 - 4)[0]
                    if actual_cc == expected_cc:
                        # Verifica che la prima stringa dopo 00 00 sia UTF-16LE plausibile
                        nxt_sep = blob.find(SEP, p0 + 2, pool_end)
                        if nxt_sep > p0 + 2 and is_plausible_utf16_str(blob[p0 + 2 : nxt_sep]):
                            return p0, expected_cc
                pos = p0 - 1

    return None


def parse_pool_and_pointers(blob: bytes, pool_start: int, char_count: int):
    pool_end = pool_start + char_count * 2
    pool = blob[pool_start:pool_end]

    str_by_off = {}
    ordered_strs = []
    pos = 2 if pool[:2] == b"\x00\x00" else 0
    while pos < len(pool):
        nxt = pool.find(SEP, pos)
        if nxt < 0:
            break
        raw = pool[pos:nxt]
        if len(raw) % 2 == 0:
            txt = raw.decode("utf-16le", errors="replace")
            char_off = pos // 2
            str_by_off[char_off] = txt
            ordered_strs.append((char_off, txt))
        pos = nxt + 4

    # Scansiona il bytecode (0..pool_start-4) per record puntatore:
    # 01 00 00 00 02 <flag:u8> <jp_off:u32> <pad1a:u32> <pad1b:u32> <en_off:u32> <pad2a:u32> <pad2b:u32>
    bytecode = blob[: pool_start - 4]
    ptr_sig = b"\x01\x00\x00\x00\x02"
    pairs = []
    used_offs = set()
    flag_counts = Counter()
    pad_nonzero = 0

    p = bytecode.find(ptr_sig)
    while p != -1 and p + 30 <= len(bytecode):
        flag = bytecode[p + 5]
        jp_off, p1a, p1b, en_off, p2a, p2b = struct.unpack_from("<IIIIII", bytecode, p + 6)
        if jp_off in str_by_off and en_off in str_by_off and jp_off != en_off:
            if p1a == 0 and p1b == 0 and p2a == 0 and p2b == 0:
                pairs.append(
                    {
                        "idx": len(pairs),
                        "bc_off": p,
                        "flag": flag,
                        "jp_off": jp_off,
                        "en_off": en_off,
                        "jp": str_by_off[jp_off],
                        "en": str_by_off[en_off],
                    }
                )
                used_offs.add(jp_off)
                used_offs.add(en_off)
                flag_counts[flag] += 1
                p = bytecode.find(ptr_sig, p + 30)
                continue
            else:
                pad_nonzero += 1
        p = bytecode.find(ptr_sig, p + 5)

    orphan_strs = [(off, txt) for off, txt in ordered_strs if off not in used_offs]
    return ordered_strs, pairs, orphan_strs, flag_counts, pad_nonzero


def scan_volume_scripts(vol_paths: list[Path], export_dir: Path | None = None):
    blocks = []
    missed_big = []
    for vp in vol_paths:
        if not vp.exists():
            continue
        with vp.open("rb") as f:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            pos = mm.find(WRAPPER_MAGIC)
            idx_in_vol = 0
            while pos != -1:
                tval = struct.unpack_from("<I", mm, pos + 6)[0]
                res = read_encrypted_safe(mm, pos + 10, RIO_KEY)
                if res is not None:
                    plain, enc_end = res
                    pool_info = find_exact_pool(plain)
                    mfc_all = extract_mfc_unicode(plain[: pool_info[0] - 4] if pool_info else plain)
                    titles = [m["text"] for m in mfc_all if "\\|" in m["text"]]

                    if pool_info is not None:
                        pool_start, char_count = pool_info
                        ordered_strs, pairs, orphans, flags, pad_nz = parse_pool_and_pointers(
                            plain, pool_start, char_count
                        )
                        sha = hashlib.sha1(plain[pool_start : pool_start + char_count * 2]).hexdigest()[:12]
                        pre_hdr = plain[max(0, pool_start - 12) : pool_start].hex()

                        ctrl = Counter()
                        special_examples = {}
                        for off, s in ordered_strs:
                            for ch in s:
                                oc = ord(ch)
                                if oc < 0x20:
                                    k = f"U+{oc:04X}"
                                    ctrl[k] += 1
                                    if k not in ("U+0003", "U+000A") and k not in special_examples:
                                        special_examples[k] = (off, s[:120])

                        rec = {
                            "vol": vp.name,
                            "wrap_idx": idx_in_vol,
                            "wrap_off": pos,
                            "enc_off": pos + 10,
                            "enc_len": enc_end - (pos + 10),
                            "tval": tval,
                            "plain_size": len(plain),
                            "pool_start": pool_start,
                            "char_count": char_count,
                            "pre_hdr": pre_hdr,
                            "pool_sha1": sha,
                            "titles": list(dict.fromkeys(titles)),
                            "mfc_count": len(mfc_all),
                            "pool_strings": len(ordered_strs),
                            "ptr_pairs": len(pairs),
                            "orphans": len(orphans),
                            "flags": dict(flags),
                            "pad_nonzero": pad_nz,
                            "ctrl_codes": dict(ctrl),
                            "special_examples": special_examples,
                            "orphan_samples": orphans[:4],
                        }
                        blocks.append(rec)

                        if export_dir is not None:
                            meta_clean = {
                                k: v
                                for k, v in rec.items()
                                if k not in ("special_examples", "orphan_samples")
                            }
                            out_obj = {
                                "meta": meta_clean,
                                "mfc_strings": mfc_all,
                                "dialogues": pairs,
                                "orphans": [{"char_off": o, "text": t} for o, t in orphans],
                            }
                            fname = f"script_{len(blocks):03d}_{pos:09x}.json"
                            (export_dir / fname).write_text(
                                json.dumps(out_obj, ensure_ascii=False, indent=2), encoding="utf-8"
                            )
                    elif len(plain) >= 50_000:
                        missed_big.append(
                            {
                                "vol": vp.name,
                                "wrap_off": pos,
                                "plain_size": len(plain),
                                "titles": titles[:2],
                                "has_jp_quote": plain.count("「".encode("utf-16le")),
                            }
                        )
                idx_in_vol += 1
                pos = mm.find(WRAPPER_MAGIC, pos + 6)
            mm.close()
    return blocks, missed_big


def main():
    # Pulisci eventuali JSON vecchi
    for old in SCRIPTS_DIR.glob("script_*.json"):
        old.unlink()

    print("1/3 Estrazione completa drcruo1...")
    drc_blocks, drc_missed = scan_volume_scripts([RAW_DIR / "muvluv16.rio.drcruo1"], export_dir=SCRIPTS_DIR)

    print("2/3 Scansione ruo1...")
    ruo_blocks, ruo_missed = scan_volume_scripts([RAW_DIR / "muvluv16.rio.ruo1"], export_dir=None)

    print("3/3 Scansione base (muvluv16.rio + .002)...")
    base_blocks, base_missed = scan_volume_scripts(
        [RAW_DIR / "muvluv16.rio", RAW_DIR / "muvluv16.rio.002"], export_dir=None
    )

    total_pool = sum(b["pool_strings"] for b in drc_blocks)
    total_pairs = sum(b["ptr_pairs"] for b in drc_blocks)
    total_orph = sum(b["orphans"] for b in drc_blocks)
    all_ctrl = Counter()
    all_flags = Counter()
    all_specials = {}
    for b in drc_blocks:
        all_ctrl.update(b["ctrl_codes"])
        all_flags.update(b["flags"])
        for k, v in b["special_examples"].items():
            all_specials.setdefault(k, v)

    ruo_shas = {b["pool_sha1"] for b in ruo_blocks}
    changed_in_drc = [b for b in drc_blocks if b["pool_sha1"] not in ruo_shas]

    drc_titles = {t for b in drc_blocks for t in b["titles"]}
    base_titles = {t for b in base_blocks for t in b["titles"]}
    ruo_titles = {t for b in ruo_blocks for t in b["titles"]}

    rep = []
    rep.append("=" * 80)
    rep.append("RIEPILOGO ESTRAZIONE SCRIPT INTEGRALE v2 (rUGP)")
    rep.append("=" * 80)
    rep.append(f"Blocchi script trovati -> base: {len(base_blocks)} | ruo1: {len(ruo_blocks)} | drcruo1: {len(drc_blocks)}")
    rep.append(f"Blocchi >=50KB SENZA pool -> base: {len(base_missed)} | ruo1: {len(ruo_missed)} | drcruo1: {len(drc_missed)}")
    rep.append("")
    rep.append(f"TOTALE drcruo1 -> Stringhe nel pool  : {total_pool}")
    rep.append(f"TOTALE drcruo1 -> Coppie JP/EN (ptr) : {total_pairs} ({total_pairs * 2} stringhe coperte = {100.0 * total_pairs * 2 / max(total_pool, 1):.2f}%)")
    rep.append(f"TOTALE drcruo1 -> Stringhe orfane    : {total_orph}")
    rep.append(f"Flag puntatori bytecode              : {dict(all_flags)}")
    rep.append(f"Codici controllo (< U+0020) nel pool : {dict(all_ctrl.most_common())}")
    rep.append(f"Titoli solo in base (assenti drcruo1): {len(base_titles - drc_titles)} -> {sorted(base_titles - drc_titles)}")
    rep.append(f"Titoli solo in ruo1 (assenti drcruo1): {len(ruo_titles - drc_titles)} -> {sorted(ruo_titles - drc_titles)}")
    rep.append(f"Capitoli modificati in Director's Cut: {len(changed_in_drc)}")

    if drc_missed:
        rep.append("\nBLOCCHI >=50KB SENZA POOL IN drcruo1:")
        for m in drc_missed[:15]:
            rep.append(f"  @ {m['wrap_off']:#010x} size={m['plain_size']:>8} B | 「={m['has_jp_quote']} | {m['titles']}")

    if all_specials:
        rep.append("\nESEMPI CODICI CONTROLLO RARI (diversi da U+0003 e U+000A):")
        for k, (off, s) in sorted(all_specials.items()):
            rep.append(f"  {k} @ char {off}: {s!r}")

    rep.append("\nELENCO COMPLETO CAPITOLI ESTRATTI DA drcruo1:")
    for i, b in enumerate(drc_blocks, 1):
        t_str = b["titles"][0] if b["titles"] else "(senza titolo)"
        diff_mark = "*" if b["pool_sha1"] not in ruo_shas else " "
        rep.append(
            f"  {diff_mark} [{i:03d}] @ {b['wrap_off']:#010x} | pairs={b['ptr_pairs']:>5} "
            f"pool={b['pool_strings']:>5} orph={b['orphans']:>4} mfc={b['mfc_count']:>3} | {t_str}"
        )

    orphan_ex = []
    for i, b in enumerate(drc_blocks, 1):
        for off, txt in b["orphan_samples"]:
            orphan_ex.append(f"  [cap {i:03d} @ char {off}] {txt[:100]!r}")
            if len(orphan_ex) >= 15:
                break
        if len(orphan_ex) >= 15:
            break
    if orphan_ex:
        rep.append("\nCAMPIONE EVENTUALI STRINGHE ORFANE:")
        rep.extend(orphan_ex)

    rep_path = OUT_DIR / "dump_report_v2.txt"
    rep_path.write_text("\n".join(rep), encoding="utf-8")
    print("\n".join(rep[:30]))
    print(f"\nReport v2 salvato in: {rep_path}")


if __name__ == "__main__":
    main()