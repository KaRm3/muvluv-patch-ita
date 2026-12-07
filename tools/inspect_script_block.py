import math
import mmap
import re
import struct
from collections import Counter
from pathlib import Path

WORK_DIR = Path(r"C:\ProgettiVNS\muvluv_patch_ita")
RAW_DIR = WORK_DIR / "raw"
DEC_DIR = WORK_DIR / "extracted" / "decrypted_blocks" / "drcruo1"
OUT_PATH = WORK_DIR / "extracted" / "block_anatomy.txt"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def inspect_bin(bin_path: Path, out: list[str]):
    b = bin_path.read_bytes()
    n = len(b)
    u32_12 = struct.unpack_from("<I", b, 12)[0]
    out.append("=" * 72)
    out.append(f"FILE: {bin_path.name} | size={n} ({n:#x}) | u32@+12={u32_12} ({u32_12:#x})")
    out.append(f"head[0:128]: {b[:128].hex()}")

    # Controlla cosa c'e esattamente attorno a u32@+12 (+0, +12, +16)
    for label, off in [("u32", u32_12), ("u32+12", u32_12 + 12), ("u32+16", u32_12 + 16)]:
        if 0 <= off < n - 32:
            s = max(0, off - 16)
            out.append(f"  @{label} ({off:#x}) [-16:+48]: {b[s:off+48].hex()}")

    # Profilo di entropia a 16 sezioni per vedere zone compresse vs testo/bytecode
    out.append("\nProfilo entropia (16 fasce):")
    step = max(1, n // 16)
    for i in range(0, n, step):
        chunk = b[i : i + step]
        zeros = chunk.count(0) / len(chunk)
        out.append(f"  {i:#08x}..{i+len(chunk):#08x} | H={entropy(chunk):.2f} | zero={zeros:.1%} | head={chunk[:12].hex()}")

    # Ricerca parole chiave in vari encoding
    out.append("\nRicerca keyword (encoding diversi):")
    terms = [
        ("ASCII 'Meiya'", b"Meiya"),
        ("ASCII 'Takeru'", b"Takeru"),
        ("ASCII 'Unlimited'", b"Unlimited"),
        ("ASCII '\\|'", b"\\|"),
        ("UTF16LE 'Meiya'", "Meiya".encode("utf-16le")),
        ("UTF16LE 'Takeru'", "Takeru".encode("utf-16le")),
        ("UTF16LE '\\|'", "\\|".encode("utf-16le")),
        ("UTF16BE 'Meiya'", "Meiya".encode("utf-16be")),
        ("UTF16BE '\\|'", "\\|".encode("utf-16be")),
        ("CP932 '冥夜'", "冥夜".encode("cp932")),
        ("CP932 '武'", "武".encode("cp932")),
        ("CP932 '「'", "「".encode("cp932")),
        ("UTF16LE '「'", "「".encode("utf-16le")),
        ("UTF16LE '冥夜'", "冥夜".encode("utf-16le")),
        ("UTF16BE '「'", "「".encode("utf-16be")),
        ("UTF8 '「'", "「".encode("utf-8")),
        ("zlib 789C", b"\x78\x9c"),
        ("zlib 78DA", b"\x78\xda"),
    ]
    for label, pat in terms:
        cnt = b.count(pat)
        first = b.find(pat)
        if cnt:
            ctx = b[max(0, first - 16) : min(n, first + 48)].hex()
            out.append(f"  {label:<18}: {cnt:>6} hit | primo @ {first:#x} | ctx={ctx}")
        else:
            out.append(f"  {label:<18}:      0 hit")

    # Estrai un campione di sequenze UTF-16LE o ASCII lunghe (senza richiedere ff fe ff)
    out.append("\nCampione frasi ASCII (>=24 char) nel blocco:")
    ascii_hits = [m.group(0).decode("ascii") for m in re.finditer(rb"[A-Za-z][A-Za-z0-9 ,.'?!:;\"()\\|/\-]{24,}", b)]
    out.append(f"  Totale ASCII >=24: {len(ascii_hits)}")
    for s in ascii_hits[:15]:
        out.append(f"    {s!r}")

    out.append("\nCampione frasi UTF-16LE ASCII (>=16 char) nel blocco:")
    u16_hits = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){16,}", b):
        u16_hits.append(m.group(0).decode("utf-16le"))
    out.append(f"  Totale UTF-16LE ASCII >=16: {len(u16_hits)}")
    for s in u16_hits[:15]:
        out.append(f"    {s!r}")

    # Campione di zona ad alta densita di testo intorno al primo hit UTF16LE o ASCII se presente
    first_pipe = b.find("\\|".encode("utf-16le"))
    if first_pipe >= 0:
        # Cerca anche il secondo/terzo hit (dopo il titolo)
        pos = first_pipe
        out.append("\nPrimi 5 contesti attorno a UTF-16LE '\\|':")
        for k in range(5):
            if pos < 0:
                break
            seg = b[max(0, pos - 40) : min(n, pos + 80)]
            try:
                txt = seg.decode("utf-16le", errors="replace")
            except Exception:
                txt = ""
            out.append(f"  #{k+1} @ {pos:#x}: hex={seg[:32].hex()} | txt={txt!r}")
            pos = b.find("\\|".encode("utf-16le"), pos + 4)


def scan_all_wrappers(out: list[str]):
    out.append("\n" + "=" * 72)
    out.append("CONTEGGIO RAPIDO WRAPPER (05 6e 03 01 00 00) SU TUTTI I VOLUMI")
    magic = b"\x05\x6e\x03\x01\x00\x00"
    for name in ["muvluv16.rio", "muvluv16.rio.002", "muvluv16.rio.ruo1", "muvluv16.rio.drcruo1"]:
        p = RAW_DIR / name
        if not p.exists():
            continue
        with p.open("rb") as f:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            pos = mm.find(magic)
            types = Counter()
            big_blocks = []
            while pos >= 0:
                if pos + 18 <= len(mm):
                    tval = struct.unpack_from("<I", mm, pos + 6)[0]
                    types[tval] += 1
                    u0, u1 = struct.unpack_from("<II", mm, pos + 10)
                    s1 = (~(u0 ^ 0xC92E568B)) & 0xFFFFFFFF
                    s2 = (u1 ^ 0xC92E568F) >> 3
                    if s1 == s2 and s1 >= 50_000:
                        big_blocks.append((pos + 10, tval, s1))
                pos = mm.find(magic, pos + 6)
            mm.close()
        out.append(
            f"  {name:<22}: totale={sum(types.values()):>4} | "
            f"blocchi >=50KB={len(big_blocks):>3} | tipi={dict(types.most_common(6))}"
        )


def main():
    out = []
    bins = sorted(DEC_DIR.glob("*.bin"), key=lambda p: -p.stat().st_size)
    if not bins:
        print(f"Nessun .bin trovato in {DEC_DIR}")
        return
    # Ispeziona il blocco piu grande (1.58 MB) e il secondo (735 KB)
    for bp in bins[:2]:
        inspect_bin(bp, out)
    scan_all_wrappers(out)

    OUT_PATH.write_text("\n".join(out), encoding="utf-8")
    print(f"Salvato: {OUT_PATH} ({OUT_PATH.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()