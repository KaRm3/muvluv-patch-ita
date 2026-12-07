import argparse
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path

# Estensioni note
DIRECT_SCRIPT_EXTS = {
    ".txt", ".ks", ".scn", ".scr", ".lua", ".json", ".xml", ".csv",
    ".tsv", ".rpy", ".rpyc", ".snr", ".mes", ".mjs", ".wsc", ".ast",
    ".s", ".script", ".msg", ".ini", ".cfg"
}

VN_ARCHIVE_EXTS = {
    ".rio", ".rpo", ".ami", ".arc", ".dat", ".bin", ".pak", ".pac",
    ".xp3", ".ypf", ".cpk", ".afs", ".rpa", ".pck", ".fs", ".obb"
}

MEDIA_OR_BINARY_EXTS = {
    ".exe", ".dll", ".pdb", ".sys", ".ogg", ".wav", ".mp3", ".flac",
    ".opus", ".m4a", ".wma", ".hca", ".adx", ".mp4", ".avi", ".wmv",
    ".mpg", ".mpeg", ".mkv", ".webm", ".ogv", ".png", ".jpg", ".jpeg",
    ".bmp", ".tga", ".dds", ".webp", ".ico", ".ttf", ".otf", ".woff"
}

# Magic bytes di file chiaramente non-script
SKIP_MAGIC = (
    b"MZ",                  # EXE / DLL
    b"\x89PNG\r\n\x1a\n",   # PNG
    b"\xff\xd8\xff",        # JPEG
    b"OggS",                # OGG audio/video
    b"RIFF",                # WAV / AVI / WEBP
    b"fLaC",                # FLAC
    b"ID3",                 # MP3
    b"DDS ",                # DirectDraw Surface
    b"\x00\x00\x01\xba",    # MPEG
    b"\x1aE\xdf\xa3",       # MKV / WebM
)

# Magic bytes di archivi VN / generici
ARCHIVE_MAGIC = {
    b"rUGP": "Archivio rUGP (Muv-Luv / Age)",
    b"RIO": "Header RIO (rUGP)",
    b"AMI": "Archivio AMI (Muv-Luv translation)",
    b"PK\x03\x04": "Archivio ZIP",
    b"XP3\r\n": "Archivio KiriKiri XP3",
    b"YPF\x00": "Archivio YU-RIS YPF",
}

NAME_HINTS = (
    "script", "scenario", "scn", "story", "text", "msg", "dialogue",
    "dialog", "lang", "english", "japanese", "rio", "data", "patch",
    "update", "extra", "unlimited", "alt"
)

# Regex su byte per trovare stringhe leggibili e virgolette giapponesi/inglesi
RE_ASCII_SENTENCE = re.compile(rb"[A-Za-z][A-Za-z0-9 ,.'?!:;\"-]{18,}")
RE_UTF16_ASCII = re.compile(rb"(?:[A-Za-z]\x00){10,}")
JP_BRACKETS_UTF8 = (b"\xe3\x80\x8c", b"\xe3\x80\x8d", b"\xe3\x80\x8e", b"\xe3\x80\x8f")
JP_BRACKETS_SJIS = (b"\x81\x75", b"\x81\x76", b"\x81\x77", b"\x81\x78")


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def read_sample(file_path: Path, chunk_size: int = 512 * 1024) -> tuple[bytes, bytes]:
    """Legge l'intestazione e un campione (inizio + centro per file grandi)."""
    size = file_path.stat().st_size
    with file_path.open("rb") as f:
        head = f.read(chunk_size)
        if size > chunk_size * 2:
            f.seek(size // 2)
            mid = f.read(chunk_size)
            return head[:32], head + mid
        return head[:32], head


def format_size(num_bytes: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if num_bytes < 1024:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= 1024
    return f"{num_bytes:.1f} TB"


def detect_encoding_and_text(sample: bytes) -> tuple[str, float]:
    """Restituisce l'encoding probabile e il rapporto di caratteri stampabili."""
    if not sample:
        return "vuoto", 0.0

    # Controllo UTF-16LE (molti byte null alternati)
    if sample.startswith(b"\xff\xfe") or (len(sample) > 64 and sample[1::2].count(0) > len(sample) * 0.3):
        try:
            decoded = sample.decode("utf-16le", errors="ignore")
            printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
            return "utf-16le", printable / max(len(decoded), 1)
        except Exception:
            pass

    for enc in ("utf-8", "cp932"):
        try:
            decoded = sample.decode(enc)
            printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
            return enc, printable / max(len(decoded), 1)
        except UnicodeDecodeError:
            continue

    # Fallback: rapporto ASCII stampabile grezzo
    printable_bytes = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    return "binario", printable_bytes / len(sample)


def analyze_file(file_path: Path, root: Path) -> dict | None:
    try:
        size = file_path.stat().st_size
        if size == 0:
            return None
        magic, sample = read_sample(file_path)
    except (OSError, PermissionError):
        return None

    ext = file_path.suffix.lower()
    rel_path = str(file_path.relative_to(root))
    rel_lower = rel_path.lower()

    # Esclusione rapida di media/eseguibili noti
    if any(magic.startswith(m) for m in SKIP_MAGIC):
        return None
    if ext in MEDIA_OR_BINARY_EXTS:
        return None

    score = 0
    reasons = []
    category = None

    # 1. Controllo magic bytes di archivi VN
    for sig, label in ARCHIVE_MAGIC.items():
        if sig in magic:
            score += 40
            reasons.append(label)
            category = "archive"
            break

    # 2. Controllo estensione
    if ext in DIRECT_SCRIPT_EXTS:
        score += 30
        reasons.append(f"estensione script ({ext})")
        category = category or "script"
    elif ext in VN_ARCHIVE_EXTS:
        score += 35
        reasons.append(f"estensione archivio VN ({ext})")
        category = "archive"

    # 3. Indizi nel nome file o percorso
    matched_hints = [h for h in NAME_HINTS if h in rel_lower]
    if matched_hints:
        score += min(25, 10 * len(matched_hints))
        reasons.append(f"nome/percorso contiene: {', '.join(matched_hints[:3])}")

    # 4. Analisi contenuto (entropia, encoding, frasi, virgolette JP)
    entropy = shannon_entropy(sample)
    encoding, printable_ratio = detect_encoding_and_text(sample)

    ascii_matches = len(RE_ASCII_SENTENCE.findall(sample))
    utf16_matches = len(RE_UTF16_ASCII.findall(sample))
    jp_utf8_hits = sum(sample.count(b) for b in JP_BRACKETS_UTF8)
    jp_sjis_hits = sum(sample.count(b) for b in JP_BRACKETS_SJIS)

    if encoding in ("utf-8", "cp932", "utf-16le") and printable_ratio > 0.85:
        score += 35
        reasons.append(f"testo leggibile ({encoding}, {printable_ratio:.0%})")
        category = "script"

    if jp_utf8_hits >= 4 or jp_sjis_hits >= 4:
        score += 35
        reasons.append(f"virgolette dialogo JP (UTF8:{jp_utf8_hits}, SJIS:{jp_sjis_hits})")
        category = category or "script"

    if ascii_matches >= 10:
        score += 25
        reasons.append(f"{ascii_matches}+ frasi ASCII/inglesi nel campione")
        category = category or "script"
    elif utf16_matches >= 10:
        score += 25
        reasons.append(f"{utf16_matches}+ stringhe UTF-16LE nel campione")
        category = category or "script"

    if category == "archive":
        if entropy > 7.5:
            reasons.append(f"alta entropia ({entropy:.2f}: compresso/cifrato)")
        elif entropy < 6.5:
            score += 10
            reasons.append(f"entropia moderata ({entropy:.2f}: possibile testo non compresso)")

    if score < 30:
        return None

    return {
        "path": rel_path,
        "size": size,
        "size_fmt": format_size(size),
        "ext": ext or "(nessuna)",
        "category": category or "script",
        "score": score,
        "entropy": round(entropy, 2),
        "encoding": encoding,
        "reasons": reasons,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Individua i file di script in una Visual Novel.")
    parser.add_argument("--path", required=True, help="Cartella radice della Visual Novel")
    parser.add_argument("--report", default="report_script_muvluv.txt", help="File di output del report")
    args = parser.parse_args()

    root = Path(args.path)
    if not root.exists() or not root.is_dir():
        print(f"[ERRORE] Cartella non trovata: {root}", file=sys.stderr)
        return 1

    print(f"Scansione avviata su: {root}\n")

    ext_counter = Counter()
    total_files = 0
    total_dirs = 0
    candidates = []

    for dirpath, dirnames, filenames in os.walk(root):
        total_dirs += len(dirnames)
        for fname in filenames:
            total_files += 1
            fpath = Path(dirpath) / fname
            ext_counter[fpath.suffix.lower() or "(nessuna)"] += 1
            res = analyze_file(fpath, root)
            if res:
                candidates.append(res)

    scripts = sorted(
        [c for c in candidates if c["category"] == "script"],
        key=lambda x: (-x["score"], -x["size"])
    )
    archives = sorted(
        [c for c in candidates if c["category"] == "archive"],
        key=lambda x: (-x["score"], -x["size"])
    )

    lines = []
    lines.append("=" * 72)
    lines.append(f"ANALISI VISUAL NOVEL: {root}")
    lines.append(f"Cartelle trovate: {total_dirs} | File totali: {total_files}")
    lines.append("=" * 72)

    lines.append("\n[1] ESTENSIONI PIU FREQUENTI")
    for ext, count in ext_counter.most_common(15):
        lines.append(f"  {ext:<12} : {count} file")

    lines.append("\n[2] FILE DI SCRIPT PROBABILI (TESTO / DIALOGHI DIRETTI)")
    if not scripts:
        lines.append("  Nessun file di script in chiaro rilevato. Lo script e probabilmente impacchettato negli archivi sotto.")
    else:
        for item in scripts[:40]:
            lines.append(f"  [Score {item['score']:>3}] {item['path']} ({item['size_fmt']})")
            lines.append(f"              Motivi: {'; '.join(item['reasons'])}")

    lines.append("\n[3] ARCHIVI / CONTAINER CHE POTREBBERO CONTENERE LO SCRIPT")
    if not archives:
        lines.append("  Nessun archivio VN rilevato.")
    else:
        for item in archives[:40]:
            lines.append(f"  [Score {item['score']:>3}] {item['path']} ({item['size_fmt']})")
            lines.append(f"              Motivi: {'; '.join(item['reasons'])}")

    output_text = "\n".join(lines)
    print(output_text)

    report_path = Path(args.report).resolve()
    report_path.write_text(output_text, encoding="utf-8")
    print(f"\nReport completo salvato in: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())