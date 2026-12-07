import json
import mmap
import shutil
import struct
from pathlib import Path

MASK32 = 0xFFFFFFFF
RIO_KEY = 0x7E6B8CE2

WORK_DIR = Path(r"C:\ProgettiVNS\muvluv_patch_ita")
RAW_DRC = WORK_DIR / "raw" / "muvluv16.rio.drcruo1"
EXT_DIR = WORK_DIR / "extracted"
TRANS_DIR = WORK_DIR / "translated"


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
        jp_off, p1a, p1b, en_off, p2a, p2b = struct.unpack_from("<IIIIII", bytecode, p + 6)
        if p1a == 0 and p1b == 0 and p2a == 0 and p2b == 0:
            if jp_off in str_by_off and en_off in str_by_off and jp_off != en_off:
                pairs.append(
                    {
                        "bc_off": p,
                        "jp_ptr_pos": p + 6,
                        "en_ptr_pos": p + 18,
                        "jp_off": jp_off,
                        "en_off": en_off,
                        "jp": str_by_off[jp_off],
                        "en": str_by_off[en_off],
                    }
                )
                used.add(jp_off)
                used.add(en_off)
                p = bytecode.find(ptr_sig, p + 30)
                continue
        p = bytecode.find(ptr_sig, p + 5)

    return ordered, pairs, used


def check_archive_structure(mm, woff: int):
    print("=== 1. ANALISI INDICE drcruo1 PER RIDIMENSIONAMENTO BLOCCHI ===")
    # Cerca nel file i byte dell'offset raw o codificato (id1 = (raw_off + 0xA2FB6AD1))
    toc_path = EXT_DIR / "toc_drcruo1.json"
    if toc_path.exists():
        nodes = json.loads(toc_path.read_text(encoding="utf-8"))
        # Cerca nodi vicini a woff sia con shift=0 sia con shift=1
        near0 = [n for n in nodes if n["raw_off"] is not None and abs(n["raw_off"] - woff) < 4096]
        near1 = [n for n in nodes if n["raw_off"] is not None and abs((n["raw_off"] << 1) - woff) < 4096]
        print(f"  Nodi TOC entro 4KB da {woff:#x}: shift0={len(near0)}, shift1={len(near1)}")
        for n in (near0 + near1)[:5]:
            print(f"    node #{n['idx']} class={n['class']} raw_off={n['raw_off']:#x} raw_off<<1={n['raw_off']<<1:#x} size={n['size']}")

    # Controlla l'intestazione del file drcruo1 (primi 64 byte e firma nei primi 256 KB)
    print(f"  drcruo1 head[0:32]: {mm[:32].hex()}")
    # Cerca se esiste un puntatore u32 diretto a woff o woff-delta nei primi 0x50000 byte (prima del TOC/dati)
    head_region = mm[:0x60000]
    found_refs = []
    for delta in range(0, 64):
        target = woff - delta
        for shift in (0, 1):
            if shift == 1 and (target & 1):
                continue
            raw_val = target >> shift
            id1 = (raw_val + 0xA2FB6AD1) & MASK32
            for label, val in [(f"direct-{delta}>>{shift}", raw_val), (f"id1-{delta}>>{shift}", id1)]:
                p = head_region.find(struct.pack("<I", val))
                if p != -1:
                    found_refs.append((label, p, val))
    print(f"  Riferimenti a {woff:#x} nei primi 384 KB di drcruo1: {found_refs[:10]}")


def main():
    woff = 0x0061D691  # Extra 10/21 (Sun)
    enc_off = woff + 10
    pool_start = 0x10C5E
    char_count = 33403

    with RAW_DRC.open("rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        check_archive_structure(mm, woff)
        plain, enc_end, low3 = read_encrypted(mm, enc_off)
        orig_enc_len = enc_end - enc_off
        mm.close()

    ordered, pairs, used = parse_pool_full(plain, pool_start, char_count)
    print("\n=== 2. ANALISI INTERNA BLOCCO EXTRA 10/21 ===")
    u12, u16, u20 = struct.unpack_from("<III", plain, 12)
    pool_end = pool_start + char_count * 2
    print(f"  plain_size={len(plain)} ({len(plain):#x}) | pool={pool_start:#x}..{pool_end:#x} | tail={len(plain)-pool_end} B")
    print(f"  header u32: @+12={u12:#x} ({u12}) | @+16={u16:#x} ({u16}) | @+20={u20:#x} ({u20})")
    print(f"  stringhe={len(ordered)}, coppie={len(pairs)}, coperte={len(used)}/{len(ordered)}")

    # Controlla se qualche offset di stringa > 1000 compare ALTROVE nel bytecode (fuori dai record mappati)
    known_ptr_positions = set()
    for pr in pairs:
        known_ptr_positions.add(pr["jp_ptr_pos"])
        known_ptr_positions.add(pr["en_ptr_pos"])

    bytecode = plain[: pool_start - 4]
    extra_hits = 0
    for off, _ in ordered:
        if off < 1000:
            continue
        needle = struct.pack("<I", off)
        p = bytecode.find(needle)
        while p != -1:
            if p not in known_ptr_positions:
                extra_hits += 1
                if extra_hits <= 5:
                    print(f"  [NOTA] Offset {off} ({off:#x}) trovato anche @ bc {p:#x}: ctx={bytecode[max(0,p-8):p+16].hex()}")
            p = bytecode.find(needle, p + 1)
    print(f"  Riferimenti extra nel bytecode per offset >= 1000: {extra_hits}")

    # Calcolo budget spazio se compattiamo JP vs manteniamo JP
    jp_chars = sum(len(pr["jp"]) + 1 for pr in pairs)
    en_chars = sum(len(pr["en"]) + 1 for pr in pairs)
    print(f"  Budget caratteri nel pool: totale={char_count} | JP={jp_chars} ({jp_chars/char_count:.1%}) | EN={en_chars} ({en_chars/char_count:.1%})")

    # === 3. TEST RICOSTRUZIONE POOL A LUNGHEZZA LIBERA (STESSA DIMENSIONE BLOCCO) ===
    # Modifichiamo le prime 5 battute inglesi rendendole MOLTO PIU LUNGHE dell'originale,
    # così TUTTI gli offset delle 400+ battute successive si spostano!
    long_italian_tests = [
        "Quel colpo di poco fa mi ha già ridotto gli scudi al dieci per cento!! E ora come cavolo faccio a ribaltare la partita?!",
        "Maledizione, muoviti, dannato catorcio! Perché diamine non riesco a inquadrarlo nel mirino nemmeno per un secondo?!",
        "Ma che razza di manovre assurde sta facendo?! Non è possibile che riesca a schivare ogni mio attacco a quella velocità!",
        "Quel mecha ha davvero una mobilità fuori dal comune... altro che il mio, sembra quasi che stia danzando in mezzo ai proiettili!",
        "Confessa, ti sei allenato di nascosto dietro le mie spalle tutte le notti per imparare queste combo, vero?! Non me la racconti giusta!",
    ]

    # Prepara la nuova mappa old_off -> new_text
    # Per testare la variazione di lunghezza SENZA cambiare la dimensione esatta del blocco cifrato,
    # accorciamo solo il testo JP dell'ultima riga del capitolo (o lasciamo padding \x00 alla fine)
    new_texts = {off: txt for off, txt in ordered}
    delta_chars = 0
    replaced_en_offs = []
    print("\n=== 3. SOSTITUZIONE PRIME 5 BATTUTE CON FRASI ITALIANE MOLTO PIU LUNGHE ===")
    for i in range(5):
        pr = pairs[i]
        orig = pr["en"]
        has_end1 = orig.endswith("\x01")
        new_s = long_italian_tests[i] + ("\x01" if has_end1 else "")
        delta_chars += len(new_s) - len(orig)
        new_texts[pr["en_off"]] = new_s
        replaced_en_offs.append((pr["en_off"], len(orig), len(new_s)))
        print(f"  [{i}] len {len(orig):>3} -> {len(new_s):>3} (+{len(new_s)-len(orig):>3}): {new_s!r}")

    # Compensa delta_chars accorciando solo le ultime stringhe JP del capitolo (non usate in lingua EN)
    # così il pool ricostruito resta <= char_count e lo portiamo esattamente a char_count con padding 00 00
    freed = 0
    for pr in reversed(pairs):
        if freed >= delta_chars:
            break
        orig_jp = new_texts[pr["jp_off"]]
        if len(orig_jp) > 2:
            new_texts[pr["jp_off"]] = "\x01" if orig_jp.endswith("\x01") else ""
            freed += len(orig_jp) - len(new_texts[pr["jp_off"]])

    # Ricostruisci il pool UTF-16LE da zero calcolando i nuovi offset di OGNI stringa
    new_pool = bytearray(b"\x00\x00")
    old_to_new_off = {}
    for old_off, _ in ordered:
        new_off = len(new_pool) // 2
        old_to_new_off[old_off] = new_off
        new_pool.extend(new_texts[old_off].encode("utf-16le"))
        new_pool.extend(b"\x00\x00")

    target_pool_bytes = char_count * 2
    assert len(new_pool) <= target_pool_bytes, f"Pool troppo grande: {len(new_pool)} > {target_pool_bytes}"
    # Padding finale con \x00 fino alla dimensione esatta del pool originale
    pad_bytes = target_pool_bytes - len(new_pool)
    new_pool.extend(b"\x00" * pad_bytes)
    assert len(new_pool) == target_pool_bytes

    # Aggiorna TUTTI i puntatori nel bytecode (sia jp_off sia en_off!)
    patched_plain = bytearray(plain)
    shifted_count = 0
    for pr in pairs:
        new_jp = old_to_new_off[pr["jp_off"]]
        new_en = old_to_new_off[pr["en_off"]]
        if new_jp != pr["jp_off"]:
            shifted_count += 1
        if new_en != pr["en_off"]:
            shifted_count += 1
        struct.pack_into("<I", patched_plain, pr["jp_ptr_pos"], new_jp)
        struct.pack_into("<I", patched_plain, pr["en_ptr_pos"], new_en)

    patched_plain[pool_start : pool_start + target_pool_bytes] = new_pool
    print(f"\n  Pool ricostruito: {len(new_pool)} B (padding coda: {pad_bytes} B) | puntatori spostati e aggiornati: {shifted_count}/{len(pairs)*2}")

    # Ricifra e verifica dimensione identica
    patched_enc = write_encrypted(bytes(patched_plain), RIO_KEY, low3=low3)
    assert len(patched_enc) == orig_enc_len, "Dimensione cifrata diversa!"
    assert read_encrypted(patched_enc, 0)[0] == bytes(patched_plain)

    out_drc = TRANS_DIR / "muvluv16.rio.drcruo1"
    shutil.copyfile(RAW_DRC, out_drc)
    with out_drc.open("r+b") as wf:
        wf.seek(enc_off)
        wf.write(patched_enc)

    print(f"\nFATTO! File di test a lunghezza libera salvato in: {out_drc}")


if __name__ == "__main__":
    main()