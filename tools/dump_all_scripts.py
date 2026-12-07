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
    """Estrae tutte le stringhe MFC Unicode (ff fe ff + len + UTF-16LE) con il loro offset."""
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


def find_exact_pool(blob: bytes) -> tuple[int, int] | None:
    """
    Trova (pool_start, char_count) esatti nel blocco decifrato:
    [u32 char_count][00 00][stringhe UTF-16LE terminate da 01 00 00 00]
    con pool_end == pool_start + char_count * 2 che termina esattamente con 01 00 00 00.
    """
    n = len(blob)
    if n < 64:
        return None

    # 1. Percorso rapido: cerca il marker ff ff ff ff 00 00 prima di char_count
    sig = b"\xff\xff\xff\xff\x00\x00"
    p = blob.find(sig)
    while p != -1:
        cc_off = p + 6
        pool_start = cc_off + 4
        if pool_start + 16 <= n:
            char_count = struct.unpack_from("<I", blob, cc_off)[0]
            pool_end = pool_start + char_count * 2
            if 16 <= char_count <= (n - pool_start) // 2 and blob[pool_start : pool_start + 2] == b"\x00\x00":
                if blob[pool_end - 4 : pool_end] == SEP:
                    return pool_start, char_count
        p = blob.find(sig, p + 2)

    # 2. Fallback: cerca qualsiasi separatore finale valido risalendo dal primo 【 o 「
    for needle in ("【".encode("utf-16le"), "「".encode("utf-16le")):
        hit = blob.find(needle)
        if hit >= 6:
            # Controlla se subito prima di hit (o 2 byte prima per 00 00) c'e char_count valido
            for delta in (2, 0):
                pool_start = hit - delta
                cc_off = pool_start - 4
                if cc_off < 0:
                    continue
                char_count = struct.unpack_from("<I", blob, cc_off)[0]
                pool_end = pool_start + char_count * 2
                if 16 <= char_count <= (n - pool_start) // 2 and blob[pool_end - 4 : pool_end] == SEP:
                    return pool_start, char_count

    return None


def parse_pool_and_pointers(blob: bytes, pool_start: int, char_count: int):
    pool_end = pool_start + char_count * 2
    pool = blob[pool_start:pool_end]

    # Spezza tutte le stringhe del pool mappando char_off -> testo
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

    # Scansiona il bytecode (0..pool_start-4) per i record puntatore:
    # 01 00 00 00 02 00 <jp_off:u32> 00000000 <en_off:u32> 00000000
    bytecode = blob[: pool_start - 4]
    ptr_sig = b"\x01\x00\x00\x00\x02\x00"
    pairs = []
    used_offs = set()
    p = bytecode.find(ptr_sig)
    while p != -1 and p + 22 <= len(bytecode):
        jp_off, z1, en_off, z2 = struct.unpack_from("<IIII", bytecode, p + 6)
        if z1 == 0 and z2 == 0 and jp_off in str_by_off and en_off in str_by_off:
            pairs.append(
                {
                    "bc_off": p,
                    "jp_off": jp_off,
                    "en_off": en_off,
                    "jp": str_by_off[jp_off],
                    "en": str_by_off[en_off],
                }
            )
            used_offs.add(jp_off)
            used_offs.add(en_off)
        p = bytecode.find(ptr_sig, p + 6)

    # Verifica eventuali stringhe nel pool non catturate dal pattern a 2 lingue
    orphan_strs = [(off, txt) for off, txt in ordered_strs if off not in used_offs]
    return ordered_strs, pairs, orphan_strs


def scan_volume_scripts(vol_paths: list[Path], export_dir: Path | None = None):
    blocks = []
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
                        ordered_strs, pairs, orphans = parse_pool_and_pointers(plain, pool_start, char_count)
                        sha = hashlib.sha1(plain[pool_start : pool_start + char_count * 2]).hexdigest()[:12]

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
                            "pool_sha1": sha,
                            "titles": list(dict.fromkeys(titles)),
                            "mfc_count": len(mfc_all),
                            "pool_strings": len(ordered_strs),
                            "ptr_pairs": len(pairs),
                            "orphans": len(orphans),
                        }
                        blocks.append(rec)

                        if export_dir is not None:
                            # Controlla codici di controllo reali solo dentro le stringhe del pool
                            ctrl = Counter()
                            for _, s in ordered_strs:
                                for ch in s:
                                    if ord(ch) < 0x20:
                                        ctrl[f"U+{ord(ch):04X}"] += 1
                            rec["ctrl_codes"] = dict(ctrl)
                            rec["orphan_samples"] = orphans[:5]

                            out_obj = {
                                "meta": {k: v for k, v in rec.items() if k != "orphan_samples"},
                                "mfc_strings": mfc_all,
                                "dialogues": pairs,
                                "orphans": [{"char_off": o, "text": t} for o, t in orphans],
                            }
                            fname = f"script_{len(blocks):03d}_{pos:09x}.json"
                            (export_dir / fname).write_text(
                                json.dumps(out_obj, ensure_ascii=False, indent=2), encoding="utf-8"
                            )
                idx_in_vol += 1
                pos = mm.find(WRAPPER_MAGIC, pos + 6)
            mm.close()
    return blocks


def main():
    report = []

    print("1/3 Scansione drcruo1 + export JSON...")
    drc_blocks = scan_volume_scripts([RAW_DIR / "muvluv16.rio.drcruo1"], export_dir=SCRIPTS_DIR)

    print("2/3 Scansione ruo1 (controllo differenze)...")
    ruo_blocks = scan_volume_scripts([RAW_DIR / "muvluv16.rio.ruo1"], export_dir=None)

    print("3/3 Scansione base (muvluv16.rio + .002)...")
    base_blocks = scan_volume_scripts([RAW_DIR / "muvluv16.rio", RAW_DIR / "muvluv16.rio.002"], export_dir=None)

    total_pool_strs = sum(b["pool_strings"] for b in drc_blocks)
    total_pairs = sum(b["ptr_pairs"] for b in drc_blocks)
    total_orphans = sum(b["orphans"] for b in drc_blocks)
    all_ctrl = Counter()
    for b in drc_blocks:
        all_ctrl.update(b.get("ctrl_codes", {}))

    report.append("=" * 78)
    report.append("RIEPILOGO ESTRAZIONE SCRIPT INTEGRALE (rUGP)")
    report.append("=" * 78)
    report.append(f"Blocchi con pool UTF-16LE in base    : {len(base_blocks)}")
    report.append(f"Blocchi con pool UTF-16LE in ruo1    : {len(ruo_blocks)}")
    report.append(f"Blocchi con pool UTF-16LE in drcruo1 : {len(drc_blocks)}")
    report.append("")
    report.append(f"TOTALE drcruo1 -> Stringhe nel pool  : {total_pool_strs}")
    report.append(f"TOTALE drcruo1 -> Coppie JP/EN (ptr) : {total_pairs} ({total_pairs * 2} stringhe coperte)")
    report.append(f"TOTALE drcruo1 -> Stringhe orfane    : {total_orphans}")
    report.append(f"Codici controllo (< U+0020) su tutto il gioco: {dict(all_ctrl.most_common())}")

    # Verifica differenze tra base / ruo1 / drcruo1 per titoli
    drc_titles = {t for b in drc_blocks for t in b["titles"]}
    base_titles = {t for b in base_blocks for t in b["titles"]}
    ruo_titles = {t for b in ruo_blocks for t in b["titles"]}
    only_base = sorted(base_titles - drc_titles)
    only_ruo = sorted(ruo_titles - drc_titles)
    report.append(f"\nTitoli solo in base (assenti in drcruo1): {len(only_base)} -> {only_base[:10]}")
    report.append(f"Titoli solo in ruo1 (assenti in drcruo1): {len(only_ruo)} -> {only_ruo[:10]}")

    # Confronto hash tra ruo1 e drcruo1
    ruo_shas = {b["pool_sha1"] for b in ruo_blocks}
    changed_in_drc = [b for b in drc_blocks if b["pool_sha1"] not in ruo_shas]
    report.append(f"Capitoli modificati/aggiunti da Director's Cut (drcruo1 != ruo1): {len(changed_in_drc)}")

    report.append("\nELENCO COMPLETO CAPITOLI ESTRATTI DA drcruo1:")
    for i, b in enumerate(drc_blocks, 1):
        t_str = b["titles"][0] if b["titles"] else "(senza titolo)"
        diff_mark = "*" if b["pool_sha1"] not in ruo_shas else " "
        report.append(
            f"  {diff_mark} [{i:03d}] @ {b['wrap_off']:#010x} | pairs={b['ptr_pairs']:>5} "
            f"pool={b['pool_strings']:>5} orph={b['orphans']:>4} mfc={b['mfc_count']:>3} | {t_str}"
        )

    # Campione di eventuali orfani per capire cosa sono (es. narrazione o opcode diverso)
    orphan_examples = []
    for i, b in enumerate(drc_blocks, 1):
        for off, txt in b.get("orphan_samples", []):
            orphan_examples.append(f"  [cap {i:03d} @ char {off}] {txt[:100]!r}")
            if len(orphan_examples) >= 25:
                break
        if len(orphan_examples) >= 25:
            break
    if orphan_examples:
        report.append("\nCAMPIONE STRINGHE ORFANE (primi 25 esempi):")
        report.extend(orphan_examples)

    rep_path = OUT_DIR / "dump_report.txt"
    rep_path.write_text("\n".join(report), encoding="utf-8")
    print("\n".join(report[:35]))
    print(f"\nReport completo salvato in: {rep_path}")
    print(f"JSON capitoli salvati in:   {SCRIPTS_DIR}")


if __name__ == "__main__":
    main()