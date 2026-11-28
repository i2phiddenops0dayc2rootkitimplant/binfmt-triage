"""Unit tests with hand built ELF and PE fixtures."""

import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TMP_ROOT = Path("/root/.temp/kali-community")
sys.path.insert(0, str(REPO_ROOT))

from triage.core import analyze_file
from triage.errors import PathEscapeError
from triage.paths import ensure_within


def build_elf_fixture():
    shstrtab = b"\x00.text\x00.dynsym\x00.strtab\x00.shstrtab\x00"
    strtab = b"\x00puts\x00printf\x00"
    dynsym = b"\x00" * 24
    dynsym += struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)
    dynsym += struct.pack("<IBBHQQ", 6, 0x12, 0, 0, 0, 0)
    text = b"hello from static fixture\xc3"

    text_offset = 64
    dynsym_offset = text_offset + len(text)
    strtab_offset = dynsym_offset + len(dynsym)
    shstrtab_offset = strtab_offset + len(strtab)
    section_offset = (shstrtab_offset + len(shstrtab) + 7) // 8 * 8

    def section(name, kind, flags, address, offset, size, link, info, alignment, entry_size):
        return struct.pack(
            "<IIQQQQIIQQ",
            name, kind, flags, address, offset, size, link, info, alignment, entry_size,
        )

    headers = [
        section(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        section(1, 1, 0x6, 0x1000, text_offset, len(text), 0, 0, 16, 0),
        section(7, 11, 0x2, 0, dynsym_offset, len(dynsym), 3, 1, 8, 24),
        section(15, 3, 0, 0, strtab_offset, len(strtab), 0, 0, 1, 0),
        section(23, 3, 0, 0, shstrtab_offset, len(shstrtab), 0, 0, 1, 0),
    ]
    ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + b"\x00" * 8
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2, 62, 1, 0x1000, 0, section_offset, 0, 64, 56, 0, 64, len(headers), 4,
    )
    padding = b"\x00" * (section_offset - (shstrtab_offset + len(shstrtab)))
    return header + text + dynsym + strtab + shstrtab + padding + b"".join(headers)


def build_pe_fixture():
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)

    coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 224, 0x0102)
    optional = bytearray(224)
    struct.pack_into("<H", optional, 0, 0x010B)
    struct.pack_into("<I", optional, 4, 0x200)
    struct.pack_into("<I", optional, 16, 0x1000)
    struct.pack_into("<I", optional, 20, 0x1000)
    struct.pack_into("<I", optional, 28, 0x400000)
    struct.pack_into("<I", optional, 32, 0x1000)
    struct.pack_into("<I", optional, 36, 0x200)

    section_header = b".text\x00\x00\x00"
    section_header += struct.pack("<IIII", 0x100, 0x1000, 0x80, 0x200)
    section_header += b"\x00" * 16
    section_header += struct.pack("<I", 0x60000020)

    body = bytearray(0x280)
    body[0:64] = dos
    body[64:68] = b"PE\x00\x00"
    body[68:88] = coff
    body[88:312] = optional
    body[312:352] = section_header
    body[512:530] = b"PE fixture marker\x00"
    return bytes(body)


class TriageTests(unittest.TestCase):
    def setUp(self):
        TMP_ROOT.mkdir(parents=True, exist_ok=True)
        holder = tempfile.TemporaryDirectory(dir=str(TMP_ROOT))
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)

    def _outside_dir(self):
        holder = tempfile.TemporaryDirectory(dir=str(TMP_ROOT))
        self.addCleanup(holder.cleanup)
        return Path(holder.name)

    def test_elf_fixture_is_analyzed(self):
        target = self.root / "sample.elf"
        payload = build_elf_fixture()
        target.write_bytes(payload)
        report = analyze_file(target)

        self.assertEqual(report["format"], "elf")
        self.assertEqual(report["architecture"], "x86-64")
        self.assertEqual(report["bitness"], 64)
        self.assertEqual(report["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertIn(".dynsym", [section["name"] for section in report["sections"]])
        names = [symbol["name"] for group in report["symbols"] for symbol in group["sample"]]
        self.assertIn("puts", names)
        self.assertIn("printf", names)
        strings = [item["value"] for item in report["strings"]["top"]]
        self.assertIn("hello from static fixture", strings)
        self.assertTrue(report["heuristics"])

    def test_pe_fixture_is_analyzed(self):
        target = self.root / "sample.exe"
        payload = build_pe_fixture()
        target.write_bytes(payload)
        report = analyze_file(target)

        self.assertEqual(report["format"], "pe")
        self.assertEqual(report["architecture"], "i386")
        self.assertEqual(report["bitness"], 32)
        self.assertEqual(report["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual([section["name"] for section in report["sections"]], [".text"])
        self.assertEqual(report["imports"], [])
        self.assertGreater(report["sections"][0]["entropy"], 0.0)

    def test_path_containment(self):
        target = self.root / "sample.elf"
        target.write_bytes(b"\x7fELF")
        outside = self._outside_dir() / "sample.elf"
        outside.write_bytes(b"\x7fELF")

        self.assertEqual(ensure_within(self.root, target, kind="file"), target)
        with self.assertRaises(PathEscapeError):
            ensure_within(self.root, outside, kind="file")

    def test_cli_help_and_version(self):
        entrypoint = REPO_ROOT / "triage.py"
        result = subprocess.run(
            [sys.executable, str(entrypoint), "--help"],
            capture_output=True, text=True, timeout=30, cwd=str(REPO_ROOT),
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("--root", result.stdout)

        version = subprocess.run(
            [sys.executable, str(entrypoint), "--version"],
            capture_output=True, text=True, timeout=30, cwd=str(REPO_ROOT),
        )
        self.assertEqual(version.returncode, 0)
        self.assertIn("1.0.0", version.stdout)

    def test_cli_report_and_outside_root_refusal(self):
        entrypoint = REPO_ROOT / "triage.py"
        target = self.root / "sample.elf"
        target.write_bytes(build_elf_fixture())

        result = subprocess.run(
            [sys.executable, str(entrypoint), str(target), "--root", str(self.root),
             "--format", "markdown"],
            capture_output=True, text=True, timeout=30, cwd=str(REPO_ROOT),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Static triage report", result.stdout)
        self.assertIn(hashlib.sha256(target.read_bytes()).hexdigest(), result.stdout)

        outside = self._outside_dir() / "sample.elf"
        outside.write_bytes(build_elf_fixture())
        refused = subprocess.run(
            [sys.executable, str(entrypoint), str(outside), "--root", str(self.root)],
            capture_output=True, text=True, timeout=30, cwd=str(REPO_ROOT),
        )
        self.assertEqual(refused.returncode, 2)
        self.assertIn("escapes --root", refused.stderr)


if __name__ == "__main__":
    unittest.main()
