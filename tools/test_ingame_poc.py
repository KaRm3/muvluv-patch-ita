import mmap
import shutil
import struct
from pathlib import Path

MASK32 = 0xFFFFFFFF
RIO_KEY = 0x7E6B8CE2

WORK_DIR = Path(r"C:\ProgettiVNS\muvluv_patch_ita")
RAW_DRC = WORK_DIR / "raw" / "muvluv16.rio.drcruo1"
TRANS_DIR = WORK_DIR / "translated"
TRANS_DIR.mkdir(parents=True, exist_ok=True)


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
        chunk_sum = struct.unpack_from("<H", data, cur)[0]
        cur += 2
        if chunk_sum != checksum:
            return None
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
            str_by_off[char_off] = (pos, end, txt)
            ordered.append((char_off, txt))
        pos = end + 2

    bytecode = blob[: pool_start - 4]
    ptr_sig = b"\x01\x00\x00\x00\x02"
    pairs = []
    used = set()
    p = bytecode.find(ptr_sig)
    while p != -1 and p + 30 <= len(bytecode):
        jp_off, p1a, p1b, en_off, p2a, p2b = struct.unpack_from("<IIIIII", bytecode, p + 6)
        if p1a == 0 and p1b == 0 and p2a == 0 and p2b == 0:
            if jp_off in str_by_off and en_off in str_by_off and jp_off != en_off:
                pairs.append(
                    {
                        "bc_off": p,
                        "jp_off": jp_off,
                        "en_off": en_off,
                        "jp": str_by_off[jp_off][2],
                        "en": str_by_off[en_off][2],
                        "en_byte_start": pool_start + str_by_off[en_off][0],
                        "en_byte_end": pool_start + str_by_off[en_off][1],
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
    """
    Trova il pool reale [char_count:u32][00 00][...][00 00] scegliendo il candidato
    che massimizza il numero di coppie JP/EN puntate dal bytecode.
    """
    n = len(blob)
    if n < 64:
        return None

    candidates = []
    pos = blob.find(b"\x00\x00", 4, n - 32)
    while pos != -1:
        cc = struct.unpack_from("<I", blob, pos - 4)[0]
        pool_end = pos + cc * 2
        if 16 <= cc and pool_end <= n and blob[pool_end - 2 : pool_end] == b"\x00\x00":
            # Controllo rapido prima stringa e ultima stringa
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


def fit_same_len(new_text: str, target_len: int) -> str:
    if len(new_text) > target_len:
        return new_text[:target_len]
    return new_text + (" " * (target_len - len(new_text)))


def patch_block_inplace(plain: bytes, pairs: list[dict], label: str) -> bytes:
    patched = bytearray(plain)
    test_payloads = [
        "TEST ITA: ÀÈÉÌÒÙ àèéìòù — Perché è così?",
        "PROVA ACCENTI: È già l'alba, più o meno!",
        "VERIFICA FONT: sì, caffè, città, virtù!",
        "MUV-LUV ITA: Funziona davvero, è ok!",
        "RIGA 5 TEST: Àà Èè Éé Ìì Òò Ùù — OK!",
    ]
    applied = 0
    print(f"\n--- Patch di test su {label} ---")
    for pr in pairs[:40]:
        if applied >= len(test_payloads):
            break
        en_raw = pr["en"]
        if any(c in en_raw for c in ("\n", "\x03", "\x05")):
            continue
        has_end1 = en_raw.endswith("\x01")
        body = en_raw[:-1] if has_end1 else en_raw
        if len(body) < 16:
            continue

        if "「" in body and body.endswith("」"):
            pre, inner = body.split("「", 1)
            inner_text = inner[:-1]
            if len(inner_text) < 14:
                continue
            new_body = f"{pre}「{fit_same_len(test_payloads[applied], len(inner_text))}」"
        else:
            new_body = fit_same_len(test_payloads[applied], len(body))

        new_full = new_body + ("\x01" if has_end1 else "")
        assert len(new_full) == len(en_raw)
        new_bytes = new_full.encode("utf-16le")
        b_start, b_end = pr["en_byte_start"], pr["en_byte_end"]
        assert len(new_bytes) == (b_end - b_start)
        patched[b_start:b_end] = new_bytes
        print(f"  ORIG: {en_raw!r}")
        print(f"  NEW : {new_full!r}")
        applied += 1

    assert applied > 0, f"Nessuna riga patchata in {label}!"
    return bytes(patched)


def main():
    patches_to_write = []

    with RAW_DRC.open("rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)

        print("=== 1. VERIFICA TUTTI I 5 EPILOGHI ===")
        epilogue_offs = [0x0D5A4855, 0x0E3416C1, 0x0F051C3F, 0x0F072FC3, 0x13627F25]
        for woff in epilogue_offs:
            plain, _, _ = read_encrypted(mm, woff + 10)
            res = find_pool_by_pointers(plain)
            if res:
                ps, cc, ordered, pairs, orphans = res
                print(
                    f"  OK @ {woff:#010x}: pool={ps:#x} cc={cc} | "
                    f"str={len(ordered)} coppie={len(pairs)} orfane={len(orphans)}"
                )
            else:
                print(f"  MANCATO @ {woff:#010x}")

        print("\n=== 2. PREPARAZIONE PATCH DI TEST (EXTRA 10/21 + EXTRA 10/22) ===")
        for label, woff in [("Extra 10/21 (Sun)", 0x0061D691), ("Extra 10/22 (Mon)", 0x008647A5)]:
            enc_off = woff + 10
            plain, enc_end, low3 = read_encrypted(mm, enc_off)
            orig_enc = mm[enc_off:enc_end]
            assert write_encrypted(plain, RIO_KEY, low3=low3) == orig_enc, f"Round-trip fallito su {label}"

            res = find_pool_by_pointers(plain)
            assert res is not None, f"Pool non trovato su {label}"
            ps, cc, ordered, pairs, orphans = res
            print(
                f"  {label} @ {woff:#x}: pool={ps:#x} cc={cc} | "
                f"str={len(ordered)} coppie={len(pairs)} orfane={len(orphans)}"
            )

            patched_plain = patch_block_inplace(plain, pairs, label)
            patched_enc = write_encrypted(patched_plain, RIO_KEY, low3=low3)
            assert len(patched_enc) == len(orig_enc)
            assert read_encrypted(patched_enc, 0)[0] == patched_plain
            patches_to_write.append((enc_off, patched_enc))

        mm.close()

    out_drc = TRANS_DIR / "muvluv16.rio.drcruo1"
    print(f"\nCreazione file di test: {out_drc} (~342 MB)...")
    shutil.copyfile(RAW_DRC, out_drc)
    with out_drc.open("r+b") as wf:
        for enc_off, patched_enc in patches_to_write:
            wf.seek(enc_off)
            wf.write(patched_enc)

    print("FATTO! Copia il file nel gioco per testare in-game.")


if __name__ == "__main__":
    main()