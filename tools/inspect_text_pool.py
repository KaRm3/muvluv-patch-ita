import struct
from collections import Counter
from pathlib import Path

WORK_DIR = Path(r"C:\ProgettiVNS\muvluv_patch_ita")
DEC_DRC = WORK_DIR / "extracted" / "decrypted_blocks" / "drcruo1"
OUT_PATH = WORK_DIR / "extracted" / "text_pool_analysis.txt"


def find_pool_bounds(b: bytes) -> tuple[int, int]:
    """Individua inizio e fine approssimativi del pool di stringhe UTF-16LE separato da 01 00 00 00."""
    sep = b"\x01\x00\x00\x00"
    # Cerca la prima occorrenza di sep seguita da caratteri UTF-16LE stampabili o 【 (10 30)
    first_dlg = b.find("【".encode("utf-16le"))
    if first_dlg < 0:
        first_dlg = b.find("「".encode("utf-16le"))
    # Torna indietro fino a quando non troviamo byte non-UTF16 plausibili
    start = first_dlg
    while start >= 2:
        # Risali di blocco in blocco cercando il primo separatore 01 00 00 00 prima della zona dialoghi
        prev = b.rfind(sep, max(0, start - 2048), start)
        if prev < 0:
            break
        seg = b[prev + 4 : start]
        if len(seg) % 2 != 0:
            break
        try:
            txt = seg.decode("utf-16le")
        except UnicodeDecodeError:
            break
        good = sum(1 for c in txt if c.isprintable() or ord(c) < 0x20)
        if not txt or good / len(txt) < 0.85:
            break
        start = prev

    last_sep = b.rfind(sep)
    # Verifica che prima di last_sep ci sia testo UTF-16LE leggibile
    end = last_sep + 4 if last_sep >= 0 else len(b)
    return start, end


def parse_pool_strings(b: bytes, start: int, end: int) -> list[tuple[int, str]]:
    """Spezza il pool sul terminatore 01 00 00 00 e restituisce (offset_nel_file, stringa)."""
    sep = b"\x01\x00\x00\x00"
    pos = start
    strings = []
    while pos < end:
        nxt = b.find(sep, pos, end)
        if nxt < 0:
            nxt = end
        raw = b[pos:nxt]
        # Se dispari, riallinea di 1 byte
        if len(raw) % 2 != 0:
            raw = raw[:-1]
        try:
            s = raw.decode("utf-16le")
        except UnicodeDecodeError:
            s = raw.decode("utf-16le", errors="replace")
        strings.append((pos, s))
        pos = nxt + 4
    return strings


def analyze_block(bp: Path, out: list[str]):
    b = bp.read_bytes()
    n = len(b)
    u32_12, u32_16, u32_20 = struct.unpack_from("<III", b, 12)
    out.append("=" * 76)
    out.append(f"BLOCCO: {bp.name} | size={n} ({n:#x})")
    out.append(f"Header u32: @+12={u32_12} ({u32_12:#x}) | @+16={u32_16} ({u32_16:#x}) | @+20={u32_20} ({u32_20:#x})")

    start, end = find_pool_bounds(b)
    pool_len = end - start
    out.append(f"Pool rilevato: {start:#x} .. {end:#x} | lunghezza={pool_len} ({pool_len:#x}) | coda dopo pool={n - end} B")
    out.append(f"  [-64..+16 attorno a start ({start:#x})]:")
    out.append(f"    HEX: {b[max(0, start-64):start+16].hex()}")
    out.append(f"  [-16..+64 attorno a end ({end:#x})]:")
    out.append(f"    HEX: {b[max(0, end-16):min(n, end+64)].hex()}")

    # Cerca nel bytecode (0..start) riferimenti numerici a start, pool_len o offset delle prime stringhe
    strings = parse_pool_strings(b, start, end)
    out.append(f"Totale segmenti separati da 01000000: {len(strings)}")

    # Controlla come il bytecode indirizza le prime 5 stringhe non vuote
    sample_offsets = [(off, off - start, (off - start) // 2, s[:30]) for off, s in strings if len(s) >= 6][:5]
    bytecode = b[:start]
    out.append("\nVerifica indirizzamento dal bytecode (primi 5 testi):")
    for idx_s, (abs_off, rel_bytes, rel_u16, preview) in enumerate(sample_offsets):
        hit_abs = bytecode.count(struct.pack("<I", abs_off))
        hit_rel_b = bytecode.count(struct.pack("<I", rel_bytes))
        hit_rel_u16 = bytecode.count(struct.pack("<I", rel_u16))
        out.append(
            f"  #{idx_s}: abs={abs_off:#x}({hit_abs} hit) | relB={rel_bytes:#x}({hit_rel_b} hit) | "
            f"relU16={rel_u16:#x}({hit_rel_u16} hit) | {preview!r}"
        )

    # Analisi completa dei caratteri di controllo (< 0x20) e backslash nel pool
    ctrl_counts = Counter()
    bs_counts = Counter()
    for _, s in strings:
        for ch in s:
            code = ord(ch)
            if code < 0x20:
                ctrl_counts[f"U+{code:04X}"] += 1
        for i, ch in enumerate(s):
            if ch == "\\" and i + 1 < len(s):
                bs_counts["\\" + s[i + 1]] += 1

    out.append(f"\nCodici controllo (< U+0020) nel pool: {dict(ctrl_counts.most_common(20))}")
    out.append(f"Sequenze backslash (\\X) nel pool:     {dict(bs_counts.most_common(20))}")

    # Campione di 30 stringhe consecutive dall'inizio del pool (mostra accoppiamento JP/EN e tag)
    out.append("\nPrime 30 stringhe del pool (con codici escaped):")
    for idx_s, (off, s) in enumerate(strings[:30]):
        out.append(f"  [{idx_s:04d} @ {off:#07x}] {s!r}")

    # Cerca esempi di stringhe contenenti codici di controllo diversi da U+0003
    out.append("\nEsempi di stringhe con codici speciali (< U+0020 o \\):")
    shown = set()
    for off, s in strings:
        specials = {f"U+{ord(c):04X}" for c in s if ord(c) < 0x20}
        for i, c in enumerate(s):
            if c == "\\" and i + 1 < len(s):
                specials.add("\\" + s[i + 1])
        new_sp = specials - shown
        if new_sp:
            shown |= new_sp
            out.append(f"  [{', '.join(sorted(new_sp))}] @ {off:#07x}: {s[:120]!r}")
        if len(shown) >= 25:
            break


def main():
    out = []
    bins = sorted(DEC_DRC.glob("*.bin"), key=lambda p: -p.stat().st_size)
    if not bins:
        print(f"Nessun .bin trovato in {DEC_DRC}")
        return
    for bp in bins[:2]:
        analyze_block(bp, out)

    OUT_PATH.write_text("\n".join(out), encoding="utf-8")
    print(f"Salvato: {OUT_PATH} ({OUT_PATH.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()