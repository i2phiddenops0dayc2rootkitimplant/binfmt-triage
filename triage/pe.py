"""Best-effort PE header, section, and import parsing."""

import struct

from .entropy import shannon_entropy
from .errors import MalformedFileError

MACHINE_NAMES = {
    0x014C: "i386",
    0x0166: "MIPS",
    0x01A2: "SH3",
    0x01C0: "ARM",
    0x01C4: "ARMNT",
    0x0200: "IA-64",
    0x8664: "x86-64",
    0xAA64: "AArch64",
}

MAX_SECTIONS = 96
MAX_IMPORTS = 64
MAX_THUNKS = 256


def _cstring(data, offset, limit=256):
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("ascii", "replace")


class PEParser:
    def __init__(self, data, import_symbol_limit=25):
        self.data = data
        self.import_symbol_limit = import_symbol_limit
        self.notes = []

    def _u16(self, offset):
        if offset < 0 or offset + 2 > len(self.data):
            raise MalformedFileError("PE structure extends past end of file")
        return struct.unpack_from("<H", self.data, offset)[0]

    def _u32(self, offset):
        if offset < 0 or offset + 4 > len(self.data):
            raise MalformedFileError("PE structure extends past end of file")
        return struct.unpack_from("<I", self.data, offset)[0]

    def _slice(self, offset, size):
        if size == 0:
            return b""
        if offset < 0 or size < 0 or offset + size > len(self.data):
            self.notes.append("section raw range outside file was skipped")
            return b""
        return self.data[offset:offset + size]

    def parse(self):
        if len(self.data) < 64 or self.data[:2] != b"MZ":
            raise MalformedFileError("missing DOS magic")
        pe_offset = self._u32(0x3C)
        if pe_offset + 24 > len(self.data) or self.data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
            raise MalformedFileError("missing PE signature")

        coff = pe_offset + 4
        machine = self._u16(coff)
        section_count = self._u16(coff + 2)
        _timestamp = self._u32(coff + 4)
        _symbol_table = self._u32(coff + 8)
        _symbol_count = self._u32(coff + 12)
        optional_size = self._u16(coff + 16)
        characteristics = self._u16(coff + 18)

        optional = coff + 20
        magic = self._u16(optional)
        if magic == 0x10B:
            bitness = 32
            directory_offset = optional + 96
            image_base_offset = optional + 28
            image_base_fmt = "<I"
        elif magic == 0x20B:
            bitness = 64
            directory_offset = optional + 112
            image_base_offset = optional + 24
            image_base_fmt = "<Q"
        else:
            raise MalformedFileError("unsupported PE optional header magic")

        if optional + optional_size > len(self.data):
            raise MalformedFileError("PE optional header extends past end of file")
        entry_point = self._u32(optional + 16)
        if image_base_offset + struct.calcsize(image_base_fmt) > len(self.data):
            raise MalformedFileError("PE image base field is truncated")
        image_base = struct.unpack_from(image_base_fmt, self.data, image_base_offset)[0]

        sections = self._sections(optional + optional_size, section_count)
        imports = self._imports(directory_offset, sections, bitness)

        return {
            "architecture": MACHINE_NAMES.get(machine, "unknown-0x%X" % machine),
            "bitness": bitness,
            "byte_order": "little",
            "file_type": "portable executable",
            "entry_point": hex(entry_point),
            "image_base": hex(image_base),
            "characteristics": hex(characteristics),
            "section_count": len(sections),
            "sections": sections,
            "imports": imports,
            "notes": self.notes,
        }

    def _sections(self, offset, count):
        if count > MAX_SECTIONS:
            self.notes.append("section table was capped at %d entries" % MAX_SECTIONS)
            count = MAX_SECTIONS
        sections = []
        for index in range(count):
            start = offset + index * 40
            if start + 40 > len(self.data):
                self.notes.append("section header table was truncated")
                break
            raw = self.data[start:start + 40]
            name = raw[:8].rstrip(b"\x00").decode("ascii", "replace")
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", raw, 8)
            _reloc_offset, _line_offset, _reloc_count, _line_count = struct.unpack_from("<IIII", raw, 24)
            flags = struct.unpack_from("<I", raw, 36)[0]
            payload = self._slice(raw_offset, raw_size)
            sections.append(
                {
                    "index": index,
                    "name": name or "section_%d" % index,
                    "type": "PE section",
                    "flags": hex(flags),
                    "address": hex(virtual_address),
                    "virtual_address": virtual_address,
                    "virtual_size": virtual_size,
                    "offset": raw_offset,
                    "size": raw_size,
                    "size_raw": raw_size,
                    "entropy": shannon_entropy(payload),
                }
            )
        return sections

    def _rva_to_offset(self, rva, sections):
        for section in sections:
            start = section["virtual_address"]
            span = max(section["virtual_size"], section["size_raw"])
            if start <= rva < start + span:
                delta = rva - start
                if delta < section["size_raw"]:
                    return section["offset"] + delta
        return None

    def _imports(self, directory_offset, sections, bitness):
        if directory_offset + 16 * 8 > len(self.data):
            self.notes.append("PE data directory table was truncated")
            return []
        import_rva = self._u32(directory_offset + 8)
        _import_size = self._u32(directory_offset + 12)
        if import_rva == 0:
            return []
        base = self._rva_to_offset(import_rva, sections)
        if base is None:
            self.notes.append("import directory RVA could not be mapped")
            return []

        results = []
        for index in range(MAX_IMPORTS):
            start = base + index * 20
            if start + 20 > len(self.data):
                self.notes.append("import descriptor table was truncated")
                break
            original_first, _stamp, _forwarder, name_rva, first_thunk = struct.unpack_from(
                "<IIIII", self.data, start
            )
            if original_first == 0 and name_rva == 0 and first_thunk == 0:
                break
            name_offset = self._rva_to_offset(name_rva, sections)
            dll = _cstring(self.data, name_offset) if name_offset is not None else "unmapped"
            thunk_rva = original_first or first_thunk
            symbols = self._thunks(thunk_rva, sections, bitness)
            results.append(
                {
                    "dll": dll,
                    "symbols": symbols[:self.import_symbol_limit],
                    "symbol_count": len(symbols),
                }
            )
        return results

    def _thunks(self, rva, sections, bitness):
        offset = self._rva_to_offset(rva, sections)
        if offset is None:
            self.notes.append("import thunk table RVA could not be mapped")
            return []
        width = 8 if bitness == 64 else 4
        fmt = "<Q" if bitness == 64 else "<I"
        ordinal_flag = 1 << (bitness - 1)
        names = []
        for index in range(MAX_THUNKS):
            position = offset + index * width
            if position + width > len(self.data):
                break
            value = struct.unpack_from(fmt, self.data, position)[0]
            if value == 0:
                break
            if value & ordinal_flag:
                names.append("ordinal_%d" % (value & 0xFFFF))
                continue
            hint_offset = self._rva_to_offset(value, sections)
            if hint_offset is None:
                names.append("unmapped")
                continue
            names.append(_cstring(self.data, hint_offset + 2) or "unnamed")
        return names
