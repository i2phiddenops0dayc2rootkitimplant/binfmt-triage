"""Orchestration for static binary triage."""

import hashlib
from pathlib import Path

from . import __version__
from .elf import ELFParser
from .entropy import shannon_entropy
from .errors import TriageError, UnsupportedFormatError
from .heuristics import assess
from .pe import PEParser
from .strings_summary import string_summary

MAX_FILE_BYTES = 128 * 1024 * 1024

LIMITATIONS = [
    "Static byte parsing only; the analyzed file is never executed.",
    "No disassembly, control-flow analysis, emulation, or sandbox run is performed.",
    "Import and symbol extraction is best-effort for common ELF and PE layouts.",
    "Entropy and packer findings are heuristics and can produce false positives.",
    "Files larger than 128 MiB are rejected before parsing.",
]


def detect_format(data):
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"MZ"):
        return "pe"
    return None


def analyze_file(path, *, min_string_length=6, max_items=25):
    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise TriageError("could not read input file: %s" % exc.strerror)
    if len(data) > MAX_FILE_BYTES:
        raise TriageError("input exceeds the 128 MiB size limit")

    fmt = detect_format(data)
    if fmt is None:
        raise UnsupportedFormatError("only ELF and PE inputs are supported")

    if fmt == "elf":
        info = ELFParser(data, symbol_limit=max_items).parse()
    else:
        info = PEParser(data, import_symbol_limit=max_items).parse()

    file_info = {
        "name": source.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "entropy": shannon_entropy(data),
    }
    info["format"] = fmt
    strings = string_summary(data, min_length=min_string_length, limit=max_items)

    return {
        "schema_version": "1.0",
        "tool": "binfmt-triage",
        "version": __version__,
        "file": file_info,
        "sha256": file_info["sha256"],
        "format": fmt,
        "architecture": info.get("architecture"),
        "bitness": info.get("bitness"),
        "byte_order": info.get("byte_order"),
        "file_type": info.get("file_type"),
        "entry_point": info.get("entry_point"),
        "section_count": info.get("section_count"),
        "sections": info.get("sections", []),
        "symbols": info.get("symbols", []),
        "imports": info.get("imports", []),
        "notes": info.get("notes", []),
        "strings": strings,
        "heuristics": assess(info, file_info, strings),
        "limitations": list(LIMITATIONS),
    }
