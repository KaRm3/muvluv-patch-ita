import json
import re
import struct
import zlib
from collections import Counter
from pathlib import Path

MASK32 = 0xFFFFFFFF
RIO_SIG = 0x596E32CD
ENC_SIG = 0x1EDB927C
OBJ_SIG = 0x29F6CBA4
ICI_SIG = 0x673CE92A

ICI_KEY = 0xB29D5A0C
RIO_KEY = 0x7E6B8CE2
KEYS = [("RIO_KEY", RIO_KEY), ("ICI_KEY", ICI_KEY)]

FLAGS_PUSHBACK = {0xC108, 0xC308}

# Tabelle ricostruite per decodifica nomi classe rUGP schema-4 (solo etichetta leggibile)
CHARMAP1 = "eaitrosdhcmnpglb"
CHARMAP2 = "_ROSMTAICBLFVGNP"
CHARMAP3 = "0123P56789_j_G___U______________"

WORK_DIR = Path(r"C:\ProgettiVNS\muvluv_patch_ita")
RAW_DIR = WORK_DIR / "raw"
OUT_DIR = WORK_DIR / "extracted"
NODES_DIR = OUT_DIR / "nodes"
OUT_DIR.mkdir(parents=True, exist_ok=True)
NODES_DIR.mkdir(parents=True, exist_ok=True)


def decode_offset(id1: int) -> int:
    return (id1 - 0xA2FB6AD1) & MASK32


def decode_size(id2: int) -> int:
    a = (id2 - 0xE7B5D9F8) & MASK32
    b = a >> 13
    return (((a - (b & 0xFFF)) << 19) | b) & MASK32


def read_encrypted_safe(data: bytes, pos: int, key: int, max_size: int = 40_000_000, min_size: int = 1):
    if pos + 8 > len(data):
        return None
    size1 = struct.unpack_from("<I", data, pos)[0] ^ 0xC92E568B
    size2 = struct.unpack_from("<I", data, pos + 4)[0] ^ 0xC92E568F
    size2 >>= 3
    size1 = (~size1) & MASK32
    if size1 != size2 or size1 < min_size or size1 > max_size:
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


class Reader:
    def __init__(self, data: bytes):
        self.d = data
        self.p = 0

    def u8(self) -> int:
        v = self.d[self.p]; self.p += 1; return v

    def u16(self) -> int:
        v = struct.unpack_from("<H", self.d, self.p)[0]; self.p += 2; return v

    def i32(self) -> int:
        v = struct.unpack_from("<i", self.d, self.p)[0]; self.p += 4; return v

    def raw(self, n: int) -> bytes:
        v = self.d[self.p : self.p + n]; self.p += n; return v

    def count(self) -> int:
        v = self.u16()
        if v == 0xFFFF:
            v = self.i32() & MASK32
        return v


class ConcatVolumes:
    """Espone uno o piu volumi .rio come spazio di indirizzamento continuo."""

    def __init__(self, paths: list[Path]):
        self.files = []
        self.ranges = []
        cur = 0
        for p in paths:
            size = p.stat().st_size
            self.files.append(p.open("rb"))
            self.ranges.append((cur, cur + size, size))
            cur += size
        self.total_size = cur

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < 0 or offset >= self.total_size or length <= 0:
            return b""
        remaining = min(length, self.total_size - offset)
        chunks = []
        pos = offset
        for f, (start, end, _) in zip(self.files, self.ranges):
            if pos >= end:
                continue
            if pos < start:
                break
            take = min(remaining, end - pos)
            f.seek(pos - start)
            chunks.append(f.read(take))
            pos += take
            remaining -= take
            if remaining <= 0:
                break
        return b"".join(chunks)

    def find_enc_sig(self) -> int:
        magic = struct.pack("<I", ENC_SIG)
        # Cerca nei primi 4 MB del primo volume
        head = self.read_at(0, min(4 * 1024 * 1024, self.total_size))
        return head.find(magic)

    def close(self):
        for f in self.files:
            f.close()


def decode_class_name(enc: bytes) -> str:
    out = bytearray()
    bitpos = 0

    def getbit():
        nonlocal bitpos
        if bitpos >= len(enc) * 8:
            return -1
        b = (enc[bitpos >> 3] >> (bitpos & 7)) & 1
        bitpos += 1
        return b

    def getbits(n):
        v = 0
        for k in range(n):
            b = getbit()
            if b < 0:
                return -1
            v |= b << k
        return v

    if getbit() == 0:
        out.append(ord("C"))
    while True:
        b = getbit()
        if b < 0:
            break
        if b == 0:
            idx = getbits(4)
            if idx < 0:
                break
            out.append(ord(CHARMAP1[idx]))
        elif getbit() != 0:
            idx = getbits(5)
            if idx < 0:
                break
            out.append(ord(CHARMAP3[idx]))
        else:
            idx = getbits(4)
            if idx < 0:
                break
            if idx != 0:
                out.append(ord(CHARMAP2[idx]))
            else:
                c = getbits(8)
                if c < 0:
                    break
                out.append(c)
    return bytes(out).decode("cp932", "replace")


class Walker:
    def __init__(self, blob: bytes, shift: int = 0):
        self.b = blob
        self.p = 0
        self.shift = shift
        self.classes = ["<null>", "<arc>"]
        self.nodes = []

    def u8(self):
        v = self.b[self.p]; self.p += 1; return v

    def u16(self):
        v = struct.unpack_from("<H", self.b, self.p)[0]; self.p += 2; return v

    def i32(self):
        v = struct.unpack_from("<i", self.b, self.p)[0]; self.p += 4; return v

    def read_class(self):
        wtag = self.u16()
        if wtag == 0x7FFF:
            raise ValueError("extended tag")
        obt = (((wtag & 0x8000) << 16) | (wtag & ~0x8000)) & MASK32
        if not (obt & 0x80000000):
            return None
        if wtag == 0xFFFF:
            _schema = self.u16()
            length = self.u8()
            if length == 0xFF:
                length = self.u16()
            raw = self.b[self.p : self.p + length]
            self.p += length
            name = f"{decode_class_name(raw)}[{raw.hex()[:12]}]"
            self.classes.append(name)
            return name
        idx = obt & 0x7FFFFFFF
        if idx >= len(self.classes):
            raise ValueError(f"class idx {idx} oob (len={len(self.classes)})")
        return self.classes[idx]

    def read_ctype(self):
        c = self.u16()
        if c == 0x1E57:
            return self.read_class()
        if c in (0x2D6B, 0x2F1A):
            self.u16()
            n = self.u16()
            if n >= 0x40:
                raise ValueError("basic type too long")
            self.p += n
            return "<basic>"
        raise ValueError(f"unsupported ctype {c:#06x}")

    def walk_node(self, depth=0):
        flags = self.u16()
        br = flags & 7
        if br == 0:
            if flags & 0x8000:
                self.u8()
            cls = self.read_class()
        elif br == 1:
            self.i32()
            cls = self.read_ctype()
        else:
            raise ValueError(f"unexpected branch {flags:#06x}")
        id1 = id2 = None
        if flags & 8:
            id1 = self.i32() & MASK32
            id2 = self.i32() & MASK32
        nchild = self.u16()
        if nchild in FLAGS_PUSHBACK:
            self.p -= 2
            nchild = 0
        raw_off = decode_offset(id1) if id1 is not None else None
        off = (raw_off << self.shift) if raw_off is not None else None
        size = decode_size(id2) if id2 is not None else None
        self.nodes.append(
            {
                "idx": len(self.nodes),
                "class": cls,
                "raw_off": raw_off,
                "off": off,
                "size": size,
                "flags": flags,
                "nchild": nchild,
                "depth": depth,
            }
        )
        for _ in range(nchild):
            self.walk_node(depth + 1)


def parse_ici_info(ici_path: Path) -> tuple[int, int]:
    raw = ici_path.read_bytes()
    plain, _ = read_encrypted_safe(raw, 0, ICI_KEY)
    dec = decrypt_ici(plain)
    r = Reader(dec)
    assert (r.i32() & MASK32) == ICI_SIG
    r.u16(); r.u16()
    assert r.u16() == 0xFFFF
    r.u16()
    cls_len = r.u16()
    r.raw(cls_len)
    r.count()
    aver = r.i32()
    r.i32(); r.u8(); r.u8()
    if aver >= 10:
        r.i32(); r.i32()
    r.i32(); r.i32(); r.i32()
    toc_off = r.i32() & MASK32
    toc_size = r.i32() & MASK32
    return toc_off, toc_size


def walk_toc_blob(blob: bytes, shift: int) -> tuple[str, list[dict], int, str]:
    w = Walker(blob, shift=shift)
    sig = w.i32() & MASK32
    assert sig == ENC_SIG, f"Bad TOC sig: {sig:#x}"
    _ver = w.u16()
    _hi = w.u16()
    w.u16()  # FFFF
    w.u16()  # schema
    nlen = w.u8()
    root_raw = w.b[w.p : w.p + nlen]
    w.p += nlen
    root_name = decode_class_name(root_raw)
    w.classes.append("<root_obj>")
    w.classes.append(root_name)
    top = w.u16()
    stop_msg = "OK"
    for i in range(top):
        try:
            w.walk_node()
        except (ValueError, IndexError, struct.error) as e:
            stop_msg = f"stop at child {i}/{top}: {e} @ {w.p:#x}"
            break
    return root_name, w.nodes, w.p, stop_msg


def extract_mfc_unicode_strings(blob: bytes) -> list[str]:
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


RE_ASCII_LINE = re.compile(rb"[A-Za-z][A-Za-z0-9 ,.'?!:;\"()\-]{18,}")
RE_JP_UTF16 = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]{3,}")


def extract_cp932_lines(blob: bytes) -> list[str]:
    """Cerca sequenze leggibili CP932 con caratteri giapponesi o frasi inglesi lunghe."""
    out = []
    # Stringhe null-terminated o separate da byte di controllo
    for m in re.finditer(rb"[\x20-\x7e\x81-\x9f\xe0-\xef][\x20-\x7e\x40-\xfc]{7,}", blob):
        raw = m.group(0)
        try:
            s = raw.decode("cp932")
        except UnicodeDecodeError:
            continue
        if RE_JP_UTF16.search(s) or (len(s) >= 20 and RE_ASCII_LINE.search(raw)):
            out.append(s)
    return out


def try_decode_payload(raw_buf: bytes) -> tuple[str, bytes]:
    """Tenta decifrazione ReadEncrypted (con offset 0..64) o riconoscimento diretto."""
    if not raw_buf:
        return "empty", b""

    # 1. Prova decifrazione a delta=0 prima, poi piccoli header fino a 64 byte
    for delta in [0, 4, 8, 12, 16] + list(range(2, 64, 2)):
        if delta + 10 > len(raw_buf):
            continue
        min_sz = 1 if delta == 0 else 32
        for kname, kval in KEYS:
            res = read_encrypted_safe(raw_buf, delta, kval, min_size=min_sz)
            if res is not None:
                plain, _ = res
                # Controlla se il risultato e anche zlib-compresso
                if len(plain) >= 6 and plain[0] == 0x78 and plain[1] in (0x01, 0x9C, 0xDA):
                    try:
                        return f"{kname}+delta{delta}+zlib", zlib.decompress(plain)
                    except zlib.error:
                        pass
                return f"{kname}+delta{delta}", plain

    # 2. Controllo zlib diretto
    if len(raw_buf) >= 6 and raw_buf[0] == 0x78 and raw_buf[1] in (0x01, 0x9C, 0xDA):
        try:
            return "raw+zlib", zlib.decompress(raw_buf)
        except zlib.error:
            pass

    return "raw", raw_buf


def process_archive(label: str, vol_paths: list[Path], ici_path: Path | None, summary: list[str], samples: list[str]):
    vols = ConcatVolumes(vol_paths)
    try:
        if ici_path and ici_path.exists():
            toc_off_raw, toc_size = parse_ici_info(ici_path)
            shift = 0
            toc_off = toc_off_raw
            if struct.unpack("<I", vols.read_at(toc_off, 4))[0] != ENC_SIG:
                toc_off = toc_off_raw * 2
                shift = 1
            blob = vols.read_at(toc_off, toc_size)
        else:
            toc_off = vols.find_enc_sig()
            if toc_off < 0:
                summary.append(f"[{label}] ENC_SIG non trovato!")
                return
            # Leggi fino a 2 MB di TOC (il walker si ferma da solo a fine albero)
            blob = vols.read_at(toc_off, min(2 * 1024 * 1024, vols.total_size - toc_off))
            # Auto-detect shift su ruo1 / drcruo1
            _, test_nodes, _, _ = walk_toc_blob(blob, shift=0)
            raw_offs = [n["raw_off"] for n in test_nodes if n["raw_off"] is not None]
            max_raw = max(raw_offs) if raw_offs else 0
            # Verifica quale shift produce piu decifrazioni valide sui primi 30 nodi
            best_shift = 0
            best_hits = -1
            for cand_shift in (0, 1):
                if (max_raw << cand_shift) >= vols.total_size:
                    continue
                hits = 0
                for ro in raw_offs[:40]:
                    buf = vols.read_at(ro << cand_shift, 4096)
                    mode, _ = try_decode_payload(buf)
                    if mode != "raw" and mode != "empty":
                        hits += 1
                if hits > best_hits:
                    best_hits = hits
                    best_shift = cand_shift
            shift = best_shift

        root_name, nodes, consumed, stop_msg = walk_toc_blob(blob, shift=shift)
        summary.append("=" * 72)
        summary.append(f"ARCHIVIO: {label} (totale {vols.total_size / 1024 / 1024:.2f} MB)")
        summary.append(f"TOC @ {toc_off:#x} | shift={shift} | consumed={consumed:#x} | root={root_name!r} | {stop_msg}")
        summary.append(f"Nodi totali: {len(nodes)}")

        (OUT_DIR / f"toc_{label}.json").write_text(json.dumps(nodes, indent=1), encoding="utf-8")

        cls_counts = Counter(n["class"] for n in nodes)
        summary.append("Classi piu frequenti:")
        for cname, cnt in cls_counts.most_common(12):
            summary.append(f"  {cnt:>5}x  {cname}")

        # Ordina tutti gli offset validi per stimare la dimensione reale (next_off - off)
        data_nodes = [n for n in nodes if n["off"] is not None and 0 <= n["off"] < vols.total_size]
        unique_offs = sorted({n["off"] for n in data_nodes})
        next_off_map = {}
        for i, o in enumerate(unique_offs):
            next_off_map[o] = unique_offs[i + 1] if i + 1 < len(unique_offs) else vols.total_size

        mode_counts = Counter()
        text_nodes = []
        arch_dir = NODES_DIR / label
        arch_dir.mkdir(parents=True, exist_ok=True)

        for n in data_nodes:
            off = n["off"]
            span = next_off_map[off] - off
            read_len = min(max(span, 4096), 8 * 1024 * 1024)
            raw_buf = vols.read_at(off, read_len)
            mode, payload = try_decode_payload(raw_buf)
            mode_counts[mode] += 1

            u_strs = extract_mfc_unicode_strings(payload)
            cp_strs = extract_cp932_lines(payload) if len(u_strs) < 5 else []

            # Considera candidato script se ha almeno 5 stringhe UTF-16LE o 10 CP932/dialoghi
            if len(u_strs) >= 5 or len(cp_strs) >= 10:
                text_nodes.append(
                    {
                        "idx": n["idx"],
                        "class": n["class"],
                        "off": off,
                        "mode": mode,
                        "payload_len": len(payload),
                        "n_utf16": len(u_strs),
                        "n_cp932": len(cp_strs),
                        "u_sample": u_strs[:8],
                        "cp_sample": cp_strs[:8],
                    }
                )
                base_name = f"node_{n['idx']:04d}_{off:09x}_{mode}"
                (arch_dir / f"{base_name}.bin").write_bytes(payload)
                lines_out = []
                if u_strs:
                    lines_out.append(f"=== UTF-16LE MFC ({len(u_strs)} stringhe) ===")
                    lines_out.extend(u_strs)
                if cp_strs:
                    lines_out.append(f"=== CP932/ASCII ({len(cp_strs)} stringhe) ===")
                    lines_out.extend(cp_strs)
                (arch_dir / f"{base_name}.txt").write_text("\n".join(lines_out), encoding="utf-8")

        summary.append(f"Nodi con offset valido: {len(data_nodes)} | Modalita decodifica: {dict(mode_counts)}")
        summary.append(f"Nodi con TESTO/SCRIPT trovati: {len(text_nodes)}")
        for tn in sorted(text_nodes, key=lambda x: -(x["n_utf16"] + x["n_cp932"]))[:45]:
            summary.append(
                f"  node #{tn['idx']:04d} @ {tn['off']:#010x} [{tn['mode']}] "
                f"size={tn['payload_len']:>7} B | utf16={tn['n_utf16']:>5} cp932={tn['n_cp932']:>5} | {tn['class']}"
            )

        # Salva un campione leggibile dei top 5 nodi di testo per archivio
        for tn in sorted(text_nodes, key=lambda x: -(x["n_utf16"] + x["n_cp932"]))[:5]:
            samples.append(
                f"\n==================== {label} node #{tn['idx']} @ {tn['off']:#x} "
                f"({tn['mode']}, utf16={tn['n_utf16']}, cp932={tn['n_cp932']}) ===================="
            )
            for s in (tn["u_sample"] if tn["u_sample"] else tn["cp_sample"]):
                samples.append(repr(s))

    finally:
        vols.close()


def main():
    summary = []
    samples = []

    jobs = [
        ("base", [RAW_DIR / "muvluv16.rio", RAW_DIR / "muvluv16.rio.002"], RAW_DIR / "muvluv16.rio.ici"),
        ("ruo1", [RAW_DIR / "muvluv16.rio.ruo1"], None),
        ("drcruo1", [RAW_DIR / "muvluv16.rio.drcruo1"], None),
    ]

    for label, paths, ici in jobs:
        if all(p.exists() for p in paths):
            print(f"Elaborazione {label}...")
            process_archive(label, paths, ici, summary, samples)

    sum_path = OUT_DIR / "extraction_summary.txt"
    smp_path = OUT_DIR / "script_sample.txt"
    sum_path.write_text("\n".join(summary), encoding="utf-8")
    smp_path.write_text("\n".join(samples), encoding="utf-8")

    print("\n".join(summary[:60]))
    print(f"\nRiepilogo completo: {sum_path}")
    print(f"Campioni di testo:  {smp_path}")


if __name__ == "__main__":
    main()