import json
import mmap
import re
import struct
import zlib
from collections import Counter
from pathlib import Path

MASK32 = 0xFFFFFFFF
KEYS = [
    ("RIO_KEY", 0x7E6B8CE2),
    ("ICI_KEY", 0xB29D5A0C),
]

WORK_DIR = Path(r"C:\ProgettiVNS\muvluv_patch_ita")
RAW_DIR = WORK_DIR / "raw"
OUT_DIR = WORK_DIR / "extracted"
DEC_DIR = OUT_DIR / "decrypted_blocks"
DEC_DIR.mkdir(parents=True, exist_ok=True)


def read_encrypted_safe(data, pos: int, key: int, expected_size: int | None = None):
    if pos + 8 > len(data):
        return None
    u0, u1 = struct.unpack_from("<II", data, pos)
    size1 = (~(u0 ^ 0xC92E568B)) & MASK32
    size2 = (u1 ^ 0xC92E568F) >> 3
    if size1 != size2 or size1 == 0 or size1 > 16_000_000:
        return None
    if expected_size is not None and size1 != expected_size:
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


def decrypt_ici(inp: bytes) -> bytes:
    n = len(inp)
    output = bytearray(n)
    inp = bytearray(inp)

    src = dst = 0
    chunk_count, tail_size = divmod(n, 6)
    for _ in range(chunk_count):
        output[dst + 0] = inp[src]
        output[dst + 1] = inp[src + chunk_count]
        output[dst + 2] = inp[src + chunk_count * 2]
        output[dst + 3] = inp[src + chunk_count * 3]
        output[dst + 4] = inp[src + chunk_count * 4]
        output[dst + 5] = inp[src + chunk_count * 5]
        dst += 6
        src += 1
    if tail_size:
        output[dst:] = inp[n - tail_size :]

    acc = 0
    for i in range(n):
        v = (output[i] - acc) & 0xFF
        acc = (acc + v) & 0xFF
        output[i] = v ^ 0xA5

    src = dst = 0
    chunk_count, tail_size = divmod(n, 5)
    for _ in range(chunk_count):
        inp[dst + 0] = output[src]
        inp[dst + 1] = output[src + chunk_count]
        inp[dst + 2] = output[src + chunk_count * 2]
        inp[dst + 3] = output[src + chunk_count * 3]
        inp[dst + 4] = output[src + chunk_count * 4]
        dst += 5
        src += 1
    if tail_size:
        inp[dst:] = output[n - tail_size :]

    acc = 0
    for i in range(n - 1, -1, -1):
        v = (inp[i] - acc) & 0xFF
        acc = (acc + v) & 0xFF
        inp[i] = v

    src = dst = 0
    chunk_count, tail_size = divmod(n, 3)
    for _ in range(chunk_count):
        output[dst + 0] = inp[src] ^ 0x18
        output[dst + 1] = inp[src + chunk_count] ^ 0x3F
        output[dst + 2] = inp[src + chunk_count * 2] ^ 0xE2
        dst += 3
        src += 1
    if tail_size:
        output[dst:] = inp[n - tail_size :]

    return bytes(output)


def extract_mfc_unicode(blob: bytes) -> list[str]:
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
                    res.append(text)
                    pos = end
                    continue
            except UnicodeDecodeError:
                pass
        pos = idx + 3
    return res


RE_ASCII_DIALOG = re.compile(rb"[A-Za-z][A-Za-z0-9 ,.'?!:;\"()\-]{15,}")
RE_JP_REAL = re.compile(r"[\u3040-\u309f\u30a0-\u30ff]{2,}")


def extract_clean_text(blob: bytes) -> tuple[list[str], list[str]]:
    u_strs = extract_mfc_unicode(blob)
    # Estrae frasi ASCII/inglesi e stringhe Shift-JIS contenenti almeno 2 kana reali
    other = []
    for m in re.finditer(rb"[\x20-\x7e\x81-\x9f\xe0-\xef][\x20-\x7e\x40-\xfc]{6,}", blob):
        raw = m.group(0)
        if RE_ASCII_DIALOG.search(raw):
            try:
                other.append(raw.decode("ascii"))
                continue
            except UnicodeDecodeError:
                pass
        try:
            s = raw.decode("cp932")
            if RE_JP_REAL.search(s):
                other.append(s)
        except UnicodeDecodeError:
            pass
    return u_strs, other


def inspect_toc_node_headers(report: list[str]):
    """Mostra i primi 48 byte reali di un nodo di esempio per ogni classe nel TOC base."""
    toc_path = OUT_DIR / "toc_base.json"
    if not toc_path.exists():
        return
    nodes = json.loads(toc_path.read_text(encoding="utf-8"))
    seen = {}
    for n in nodes:
        cls = n.get("class")
        off = n.get("off")
        if cls and off is not None and cls not in seen:
            seen[cls] = n

    report.append("==================== HEADER PRIMI NODI PER CLASSE (base) ====================")
    with (RAW_DIR / "muvluv16.rio").open("rb") as f:
        for cls, n in sorted(seen.items()):
            off = n["off"]
            f.seek(off)
            head = f.read(48)
            report.append(f"  node #{n['idx']:04d} @ {off:#010x} | {cls:<30s} | {head.hex()}")


def scan_archive(label: str, path: Path, max_bytes: int, report: list[str], samples: list[str]):
    size = path.stat().st_size
    limit = min(size, max_bytes)
    report.append(f"\n==================== SCANSIONE ReadEncrypted: {label} (primi {limit / 1024 / 1024:.1f} MB / {size / 1024 / 1024:.1f} MB) ====================")

    with path.open("rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        # 1. Trova tutte le posizioni che soddisfano la firma matematica di ReadEncrypted
        candidates = []
        p = mm.find(b"\x36", 3, limit - 4)
        while p != -1:
            b7 = mm[p + 4]
            if 0xC8 <= b7 <= 0xCF:
                pos = p - 3
                u0, u1 = struct.unpack_from("<II", mm, pos)
                s1 = (~(u0 ^ 0xC92E568B)) & MASK32
                s2 = (u1 ^ 0xC92E568F) >> 3
                if s1 == s2 and 8 <= s1 <= 16_000_000:
                    candidates.append((pos, s1))
            p = mm.find(b"\x36", p + 1, limit - 4)

        # Conta anche le occorrenze del wrapper magic 05 6e 03 01 00 00
        wrap_hits = 0
        wp = mm.find(b"\x05\x6e\x03\x01\x00\x00", 0, limit)
        first_wrap = wp
        while wp != -1:
            wrap_hits += 1
            wp = mm.find(b"\x05\x6e\x03\x01\x00\x00", wp + 6, limit)

        report.append(f"  Candidati firma ReadEncrypted: {len(candidates)} | Wrapper magic (056e03010000): {wrap_hits} (primo @ {first_wrap:#x})")

        key_stats = Counter()
        arch_out = DEC_DIR / label
        arch_out.mkdir(parents=True, exist_ok=True)
        decrypted_info = []

        for idx_c, (pos, sz) in enumerate(candidates):
            found = None
            for kname, kval in KEYS:
                r = read_encrypted_safe(mm, pos, kval, expected_size=sz)
                if r is not None:
                    found = (kname, r[0])
                    break
            if not found:
                key_stats["UNKNOWN_KEY"] += 1
                if key_stats["UNKNOWN_KEY"] <= 5:
                    pre = mm[max(0, pos - 16) : pos].hex()
                    report.append(f"  [UNKNOWN_KEY] @ {pos:#010x} size={sz:>8} B | pre[-16:]={pre}")
                continue

            kname, plain = found
            key_stats[kname] += 1

            # Controlla se il payload decifrato ha testo diretto, zlib o decrypt_ici
            best_blob = plain
            variant = "plain"
            u_strs, o_strs = extract_clean_text(plain)

            if not u_strs and len(o_strs) < 5:
                if len(plain) >= 6 and plain[0] == 0x78 and plain[1] in (0x01, 0x9C, 0xDA):
                    try:
                        z = zlib.decompress(plain)
                        zu, zo = extract_clean_text(z)
                        if len(zu) + len(zo) > len(u_strs) + len(o_strs):
                            best_blob, variant, u_strs, o_strs = z, "zlib", zu, zo
                    except zlib.error:
                        pass
                else:
                    ic = decrypt_ici(plain)
                    iu, io = extract_clean_text(ic)
                    if len(iu) + len(io) > len(u_strs) + len(o_strs) + 5:
                        best_blob, variant, u_strs, o_strs = ic, "ici", iu, io

            pre = mm[max(0, pos - 16) : pos].hex()
            info = (pos, sz, kname, variant, len(u_strs), len(o_strs), pre, best_blob[:16].hex())
            decrypted_info.append((info, u_strs, o_strs))

            if len(u_strs) >= 3 or len(o_strs) >= 5:
                fname = f"blk_{idx_c:04d}_{pos:09x}_{kname}_{variant}"
                (arch_out / f"{fname}.bin").write_bytes(best_blob)
                txt_lines = []
                if u_strs:
                    txt_lines.append(f"=== UTF-16LE ({len(u_strs)}) ===")
                    txt_lines.extend(u_strs)
                if o_strs:
                    txt_lines.append(f"=== CP932/ASCII ({len(o_strs)}) ===")
                    txt_lines.extend(o_strs)
                (arch_out / f"{fname}.txt").write_text("\n".join(txt_lines), encoding="utf-8")

        report.append(f"  Risultati chiavi: {dict(key_stats)}")
        decrypted_info.sort(key=lambda x: -(x[0][4] + x[0][5]))
        report.append(f"  Blocchi decifrati con successo: {len(decrypted_info)}")
        for info, _, _ in decrypted_info[:45]:
            pos, sz, kname, variant, nu, no, pre, head = info
            report.append(
                f"    @ {pos:#010x} size={sz:>8} B [{kname}/{variant}] "
                f"utf16={nu:>5} other={no:>5} | pre[-16:]={pre} | head={head}"
            )

        for info, u_strs, o_strs in decrypted_info[:6]:
            pos, sz, kname, variant, nu, no, _, _ = info
            if nu + no == 0:
                continue
            samples.append(f"\n=== {label} @ {pos:#010x} ({kname}/{variant}, size={sz}, utf16={nu}, other={no}) ===")
            for s in (u_strs[:20] if u_strs else o_strs[:20]):
                samples.append(repr(s))

        mm.close()


def main():
    report = []
    samples = []
    inspect_toc_node_headers(report)

    # Scansiona i primi 80 MB di muvluv16.rio (dove risiedono tutti gli oggetti del TOC)
    # e l'intero contenuto di ruo1 e drcruo1
    targets = [
        ("base_head80mb", RAW_DIR / "muvluv16.rio", 80 * 1024 * 1024),
        ("ruo1", RAW_DIR / "muvluv16.rio.ruo1", 500 * 1024 * 1024),
        ("drcruo1", RAW_DIR / "muvluv16.rio.drcruo1", 500 * 1024 * 1024),
    ]
    for label, path, lim in targets:
        if path.exists():
            print(f"Scansione {label}...")
            scan_archive(label, path, lim, report, samples)

    rep_path = OUT_DIR / "encrypted_scan_report.txt"
    smp_path = OUT_DIR / "decrypted_samples.txt"
    rep_path.write_text("\n".join(report), encoding="utf-8")
    smp_path.write_text("\n".join(samples), encoding="utf-8")
    print(f"Fatto! Report: {rep_path}")
    print(f"Campioni:      {smp_path}")


if __name__ == "__main__":
    main()