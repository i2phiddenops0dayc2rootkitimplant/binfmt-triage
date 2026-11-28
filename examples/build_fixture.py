#!/usr/bin/env python3
"""Write a small ELF sample for local triage experiments."""

import argparse
import struct
from pathlib import Path

VERSION = "1.0.0"


def build_elf():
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


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="build_fixture.py",
        description="Write a deterministic ELF sample with a symbol table.",
    )
    default_output = Path(__file__).resolve().with_name("minimal.elf")
    parser.add_argument("--output", default=str(default_output), help="output path")
    parser.add_argument("--force", action="store_true", help="replace an existing file")
    parser.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    args = parser.parse_args(argv)

    output = Path(args.output).expanduser()
    if output.exists() and not args.force:
        parser.error("output already exists; pass --force to replace it")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(build_elf())
    print("Wrote %s" % output.name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
