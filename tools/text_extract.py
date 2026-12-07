import mmap
import struct
from pathlib import Path

MASK32 = 0xFFFFFFFF
RIO_SIG = 0x596E32CD
ENC_SIG = 0x1EDB927C
OBJ_SIG = 0x29F6CBA4
ICI_SIG = 0x673CE92A
CORE_SIGS = {
    ICI_SIG: "ICI_SIG",
    ENC_SIG: "ENC_SIG",
    RIO_SIG: "RIO_SIG",
    OBJ_SIG: "OBJ_SIG",
}

KEYS = [
    ("RIO_KEY", 0x7E6B8CE2),
    ("ICI_KEY", 0xB29D5A0C),
]

WORK_DIR = Path(r"C:\ProgettiVNS\muvluv_patch_ita")
RAW_DIR = WORK_DIR / "raw"
OUT_DIR = WORK_DIR / "extracted"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def read_encrypted_safe(data, pos: int, key: int, max_size: int = 80_000_000):
    if pos + 8 > len(data):
        return None
    size1 = struct.unpack_from("<I", data, pos)[0] ^ 0xC92E568B
    size2 = struct.unpack_from("<I", data, pos + 4)[0] ^ 0xC92E568F
    size2 >>= 3
    size1 = (~size1) & MASK32
    if size1 != size2 or size1 == 0 or size1 > max_size:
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

    # Round 1: transpose by 6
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

    # Round 2: transpose by 5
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

    # Round 3: transpose by 3 with XOR masks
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


def extract_mfc_unicode_strings(blob: bytes) -> list[str]:
    """Estrae stringhe MFC Unicode: FF FE FF + len(u8 o FF+u16) + UTF-16LE."""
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


def test_ici():
    ici_path = RAW_DIR / "muvluv16.rio.ici"
    data = ici_path.read_bytes()
    print(f"=== TEST ICI: {ici_path.name} ({len(data)} B) ===")
    res = read_encrypted_safe(data, 0, 0xB29D5A0C)
    if not res:
        print("  [ERRORE] Decifrazione ICI fallita.")
        return
    plain, end_pos = res
    dec = decrypt_ici(plain)
    sig = struct.unpack_from("<I", dec, 0)[0]
    print(f"  ReadEncrypted OK: {len(plain)} B (usati {end_pos}/{len(data)})")
    print(f"  Signature: {sig:#010x} ({CORE_SIGS.get(sig, 'SCONOSCIUTA')})")
    (OUT_DIR / "ici_dec.bin").write_bytes(dec)
    u_strs = extract_mfc_unicode_strings(dec)
    print(f"  Stringhe UTF-16LE nell'ICI: {len(u_strs)} -> {u_strs[:15]}")


def scan_volumes():
    enc_magic = struct.pack("<I", ENC_SIG)
    volumes = [
        "muvluv16.rio",
        "muvluv16.rio.002",
        "muvluv16.rio.ruo1",
        "muvluv16.rio.drcruo1",
    ]
    sample_lines = []
    report_lines = []

    for vname in volumes:
        vpath = RAW_DIR / vname
        if not vpath.exists():
            continue
        size = vpath.stat().st_size
        print(f"\n=== SCANSIONE: {vname} ({size / 1024 / 1024:.2f} MB) ===")
        with vpath.open("rb") as f:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            head_hex = mm[:32].hex()
            print(f"  Header[0:32]: {head_hex}")
            report_lines.append(f"[{vname}] size={size} head={head_hex}")

            pos = mm.find(enc_magic)
            raw_hits = 0
            dec_ok = 0
            total_u_strs = 0

            while pos >= 0:
                raw_hits += 1
                found = None
                for kname, kval in KEYS:
                    # Prova subito dopo ENC_SIG (+4) o con eventuale campo intermedio (+8)
                    for delta in (4, 8):
                        r = read_encrypted_safe(mm, pos + delta, kval)
                        if r is not None:
                            found = (kname, delta, r[0])
                            break
                    if found:
                        break

                if found:
                    kname, delta, plain = found
                    dec_ok += 1
                    u_strs = extract_mfc_unicode_strings(plain)
                    # Controlla anche eventuale decrypt_ici se non ha testo diretto
                    ici_strs = []
                    if not u_strs and len(plain) >= 16:
                        cand = decrypt_ici(plain)
                        sig = struct.unpack_from("<I", cand, 0)[0]
                        if sig in CORE_SIGS:
                            ici_strs = extract_mfc_unicode_strings(cand)

                    total_u_strs += len(u_strs) + len(ici_strs)
                    line = (
                        f"  OK #{dec_ok:03d} @ {pos:#010x} (+{delta}, {kname}) "
                        f"plain={len(plain):>8} B | head={plain[:12].hex()} | "
                        f"utf16={len(u_strs)} ici_utf16={len(ici_strs)}"
                    )
                    report_lines.append(line)
                    if dec_ok <= 12 or len(u_strs) >= 20:
                        print(line)

                    active_strs = u_strs if u_strs else ici_strs
                    if active_strs and len(sample_lines) < 250:
                        sample_lines.append(f"\n--- {vname} @ {pos:#010x} ({kname}, {len(active_strs)} stringhe) ---")
                        for s in active_strs[:25]:
                            sample_lines.append(repr(s))

                pos = mm.find(enc_magic, pos + 4)

            print(f"  Riepilogo {vname}: ENC_SIG trovati={raw_hits}, decifrati OK={dec_ok}, stringhe UTF-16LE={total_u_strs}")
            report_lines.append(f"  SUMMARY {vname}: hits={raw_hits} ok={dec_ok} utf16={total_u_strs}\n")
            mm.close()

    (OUT_DIR / "scan_report.txt").write_text("\n".join(report_lines), encoding="utf-8")
    (OUT_DIR / "sample_strings.txt").write_text("\n".join(sample_lines), encoding="utf-8")
    print(f"\nReport salvato in: {OUT_DIR / 'scan_report.txt'}")
    print(f"Campione stringhe salvato in: {OUT_DIR / 'sample_strings.txt'}")


if __name__ == "__main__":
    test_ici()
    scan_volumes()