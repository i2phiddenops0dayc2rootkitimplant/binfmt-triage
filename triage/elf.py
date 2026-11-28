"""Best-effort ELF header, section, and symbol parsing."""

import struct

from .entropy import shannon_entropy
from .errors import MalformedFileError

MACHINE_NAMES = {
    3: "i386",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    22: "IBM S/390",
    40: "ARM",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
}

TYPE_NAMES = {
    1: "relocatable",
    2: "executable",
    3: "shared object",
    4: "core dump",
}

SHT_NAMES = {
    0: "NULL",
    1: "PROGBITS",
    2: "SYMTAB",
    3: "STRTAB",
    4: "RELA",
    5: "HASH",
    6: "DYNAMIC",
    7: "NOTE",
    8: "NOBITS",
    9: "REL",
    11: "DYNSYM",
    14: "INIT_ARRAY",
    15: "FINI_ARRAY",
    16: "PREINIT_ARRAY",
    17: "GROUP",
    18: "SYMTAB_SHNDX",
}

BINDING_NAMES = {0: "local", 1: "global", 2: "weak", 10: "unique"}
SYMBOL_TYPE_NAMES = {0: "notype", 1: "object", 2: "func", 3: "section", 4: "file"}

MAX_SECTIONS = 4096
MAX_SYMBOLS = 2048


def _cstring(blob, offset):
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end < 0:
        end = len(blob)
    return blob[offset:end].decode("utf-8", "replace")


class ELFParser:
    def __init__(self, data, symbol_limit=25):
        self.data = data
        self.symbol_limit = symbol_limit
        self.notes = []
        self.is64 = False
        self.prefix = "<"

    def _unpack(self, fmt, offset):
        full_fmt = self.prefix + fmt
        size = struct.calcsize(full_fmt)
        if offset < 0 or offset + size > len(self.data):
            raise MalformedFileError("ELF structure extends past end of file")
        return struct.unpack_from(full_fmt, self.data, offset)

    def _slice(self, offset, size):
        if size == 0:
            return b""
        if offset < 0 or size < 0 or offset + size > len(self.data):
            self.notes.append("section range outside file was skipped")
            return b""
        return self.data[offset:offset + size]

    def parse(self):
        if len(self.data) < 16 or self.data[:4] != b"\x7fELF":
            raise MalformedFileError("missing ELF magic")
        elf_class = self.data[4]
        encoding = self.data[5]
        if elf_class not in (1, 2):
            raise MalformedFileError("unsupported ELF class")
        if encoding not in (1, 2):
            raise MalformedFileError("unsupported ELF byte order")
        self.is64 = elf_class == 2
        self.prefix = "<" if encoding == 1 else ">"

        header_fmt = "HHIQQQIHHHHHH" if self.is64 else "HHIIIIIHHHHHH"
        (
            e_type,
            e_machine,
            _e_version,
            e_entry,
            _e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            _e_phentsize,
            _e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = self._unpack(header_fmt, 16)

        sections = self._sections(e_shoff, e_shentsize, e_shnum, e_shstrndx)
        symbols = self._symbols(sections)

        return {
            "architecture": MACHINE_NAMES.get(e_machine, "unknown-%d" % e_machine),
            "bitness": 64 if self.is64 else 32,
            "byte_order": "little" if encoding == 1 else "big",
            "file_type": TYPE_NAMES.get(e_type, "unknown-%d" % e_type),
            "entry_point": hex(e_entry),
            "section_count": len(sections),
            "sections": sections,
            "symbols": symbols,
            "notes": self.notes,
        }

    def _read_section_header(self, offset):
        if self.is64:
            fmt = "IIQQQQIIQQ"
        else:
            fmt = "IIIIIIIIII"
        fields = self._unpack(fmt, offset)
        names = (
            "name_offset",
            "type",
            "flags",
            "address",
            "offset",
            "size",
            "link",
            "info",
            "alignment",
            "entry_size",
        )
        return dict(zip(names, fields))

    def _sections(self, shoff, shentsize, shnum, shstrndx):
        if shoff == 0 or shentsize == 0:
            return []
        minimum = struct.calcsize(self.prefix + ("IIQQQQIIQQ" if self.is64 else "IIIIIIIIII"))
        if shentsize < minimum:
            raise MalformedFileError("ELF section entry size is too small")
        first = self._read_section_header(shoff)
        count = shnum if shnum else first["size"]
        if count > MAX_SECTIONS:
            self.notes.append("section table was capped at %d entries" % MAX_SECTIONS)
            count = MAX_SECTIONS

        raw_sections = []
        for index in range(count):
            raw_sections.append(self._read_section_header(shoff + index * shentsize))

        name_index = shstrndx
        if name_index == 0xFFFF and raw_sections:
            name_index = raw_sections[0]["link"]
        name_blob = b""
        if 0 <= name_index < len(raw_sections):
            name_section = raw_sections[name_index]
            name_blob = self._slice(name_section["offset"], name_section["size"])

        sections = []
        for index, section in enumerate(raw_sections):
            name = _cstring(name_blob, section["name_offset"]) if name_blob else ""
            payload = b"" if section["type"] == 8 else self._slice(section["offset"], section["size"])
            sections.append(
                {
                    "index": index,
                    "name": name or "section_%d" % index,
                    "type": SHT_NAMES.get(section["type"], "type-%d" % section["type"]),
                    "flags": hex(section["flags"]),
                    "address": hex(section["address"]),
                    "offset": section["offset"],
                    "size": section["size"],
                    "entropy": shannon_entropy(payload),
                    "link": section["link"],
                    "entry_size": section["entry_size"],
                    "_raw_type": section["type"],
                }
            )
        return sections

    def _symbols(self, sections):
        results = []
        for section in sections:
            if section["_raw_type"] not in (2, 11):
                continue
            link = section["link"]
            strtab = sections[link] if 0 <= link < len(sections) else None
            str_blob = b""
            if strtab is not None:
                str_blob = self._slice(strtab["offset"], strtab["size"])

            minimum = 24 if self.is64 else 16
            entry_size = section["entry_size"] or minimum
            if entry_size < minimum:
                self.notes.append("symbol table entry size was rejected")
                continue

            blob = self._slice(section["offset"], section["size"])
            samples = []
            total = 0
            undefined = 0
            for offset in range(0, len(blob) - entry_size + 1, entry_size):
                total += 1
                if total > MAX_SYMBOLS:
                    self.notes.append("symbol scan was capped at %d entries" % MAX_SYMBOLS)
                    break
                if self.is64:
                    st_name, st_info, _st_other, st_shndx, _st_value, _st_size = struct.unpack_from(
                        self.prefix + "IBBHQQ", blob, offset
                    )
                else:
                    st_name, _st_value, _st_size, st_info, _st_other, st_shndx = struct.unpack_from(
                        self.prefix + "IIIBBH", blob, offset
                    )
                name = _cstring(str_blob, st_name) if str_blob else ""
                if not name:
                    continue
                if st_shndx == 0:
                    undefined += 1
                binding = BINDING_NAMES.get(st_info >> 4, "unknown")
                symbol_type = SYMBOL_TYPE_NAMES.get(st_info & 0x0F, "unknown")
                if len(samples) < self.symbol_limit:
                    samples.append(
                        {
                            "name": name[:160],
                            "binding": binding,
                            "type": symbol_type,
                            "undefined": st_shndx == 0,
                        }
                    )
            results.append(
                {
                    "section": section["name"],
                    "entries": total,
                    "undefined": undefined,
                    "sample": samples,
                }
            )
        for section in sections:
            section.pop("_raw_type", None)
        return results
