"""PE parsing from raw bytes. No pefile, no lief, no struct libraries.

Everything here reads the file format by hand, which is the point: a parser that can be explained
line by line is worth more than one that wraps something.

Malformed input is expected, not exceptional. Every loop is bounded and every read is checked, so a
truncated or deliberately broken file returns what it could parse plus a warning, rather than raising
somewhere deep in a struct unpack.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field

# Reasonable ceilings. A PE with more than this many sections is not a real PE.
MAX_SECTIONS = 96
MAX_IMPORT_DESCRIPTORS = 4096
MAX_THUNKS_PER_DLL = 8192
MAX_NAME_LEN = 256
MAX_EXPORTS = 20000

MACHINE_NAMES = {
    0x014C: "i386",
    0x8664: "amd64",
    0x01C0: "arm",
    0x01C4: "armv7",
    0xAA64: "arm64",
    0x0200: "ia64",
}

# Section characteristic bits that decide what the page is allowed to do.
SCN_CNT_CODE = 0x00000020
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

DIR_IMPORT = 1
DIR_EXPORT = 0


class ParseError(Exception):
    """Raised only when the file cannot be a PE at all (no MZ, no PE header)."""


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte. 8.0 means every value equally likely.

    A list histogram beats Counter here - I checked, expecting the opposite. On 1 MB of 256 distinct
    byte values: Counter 18.3 ms, plain loop 17.2 ms, same answer. Dict operations cost more than
    incrementing a list slot. Counter only wins on sparse data.
    """
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    result = 0.0
    for count in counts:
        if count:
            p = count / total
            result -= p * math.log2(p)
    return result


# TODO: this is the biggest known gap and I keep not fixing it.
#
# One number per section is wrong for .rsrc. AppVPolicy.dll has a 272 KB resource section that is
# almost all zeroes with one dense block inside it. This returns the average of the two, so a packed
# payload hidden in a resource reads as an ordinary resource section. Per-region entropy - chunk it,
# report the max - would fix it, and I don't think the false-positive rate on .rsrc would move much.
#
# There is a test for it, marked xfail. tests/test_heuristics.py::test_a_dense_block_inside_rsrc_is_seen



@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int
    characteristics: int
    _data: bytes = b""

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_EXECUTE)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_WRITE)

    @property
    def readable(self) -> bool:
        return bool(self.characteristics & SCN_MEM_READ)

    @property
    def entropy(self) -> float:
        return entropy(self._data)

    def contains(self, rva: int) -> bool:
        return self.virtual_address <= rva < self.virtual_address + max(
            self.virtual_size, self.raw_size
        )

    def perms(self) -> str:
        return ("r" if self.readable else "-") + (
            "w" if self.writable else "-"
        ) + ("x" if self.executable else "-")

    def overlaps(self, other: "Section") -> bool:
        start = max(self.virtual_address, other.virtual_address)
        end = min(
            self.virtual_address + max(self.virtual_size, self.raw_size),
            other.virtual_address + max(other.virtual_size, other.raw_size),
        )
        return start < end


@dataclass
class PE:
    path: str
    size: int
    machine: int = 0
    timestamp: int = 0
    is_64bit: bool = False
    entry_point: int = 0
    image_base: int = 0
    section_alignment: int = 0
    file_alignment: int = 0
    size_of_image: int = 0
    size_of_headers: int = 0
    characteristics: int = 0
    subsystem: int = 0
    dll_characteristics: int = 0
    sections: list[Section] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    imports_ordinal_only: dict[str, int] = field(default_factory=dict)
    exports: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def machine_name(self) -> str:
        return MACHINE_NAMES.get(self.machine, f"0x{self.machine:04x}")

    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & 0x2000)

    @property
    def entry_section(self) -> Section | None:
        for section in self.sections:
            if section.contains(self.entry_point):
                return section
        return None

    def rva_to_offset(self, rva: int) -> int | None:
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size:
                    return None  # in the virtual tail, not backed by a file byte
                return section.raw_pointer + delta
        if rva < self.size_of_headers:
            return rva
        return None

    @property
    def imported_apis(self) -> set[str]:
        out: set[str] = set()
        for names in self.imports.values():
            out.update(names)
        return out

    @property
    def used_apis(self) -> set[str]:
        """Imported, minus anything this image also exports.

        kernel32 forwards the WinAPI: it exports VirtualAllocEx and also lists it as an import,
        because a forwarder is an import by definition. Counting those as "uses" makes every system
        library look like an injector - which is exactly what this scored 100/100 on before the
        subtraction.
        """
        return self.imported_apis - set(self.exports)


def _read(data: bytes, offset: int, length: int) -> bytes | None:
    if offset < 0 or length < 0 or offset + length > len(data):
        return None
    return data[offset : offset + length]


def _u16(data: bytes, offset: int) -> int | None:
    chunk = _read(data, offset, 2)
    return None if chunk is None else struct.unpack_from("<H", chunk)[0]


def _u32(data: bytes, offset: int) -> int | None:
    chunk = _read(data, offset, 4)
    return None if chunk is None else struct.unpack_from("<I", chunk)[0]


def _u64(data: bytes, offset: int) -> int | None:
    chunk = _read(data, offset, 8)
    return None if chunk is None else struct.unpack_from("<Q", chunk)[0]


def _cstring(data: bytes, offset: int, limit: int = MAX_NAME_LEN) -> str:
    """A NUL-terminated string, clamped to the end of the buffer.

    Reads near the end of a file are the normal case, not the exception: the last import name
    usually has fewer than MAX_NAME_LEN bytes after it. Requiring a full MAX_NAME_LEN window was
    silently returning "" for every name in the last region, which is why imports came back empty
    the first time this ran.
    """
    if offset < 0 or offset >= len(data):
        return ""
    end = min(len(data), offset + limit)
    chunk = data[offset:end]
    nul = chunk.find(b"\0")
    if nul >= 0:
        chunk = chunk[:nul]
    return chunk.decode("latin-1", "replace")


def parse(data: bytes, path: str = "<memory>") -> PE:
    """Parse a PE image. Raises ParseError only if there is no PE header at all."""
    pe = PE(path=path, size=len(data))

    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ParseError("no MZ signature")

    e_lfanew = _u32(data, 0x3C)
    if e_lfanew is None or _read(data, e_lfanew, 4) != b"PE\0\0":
        raise ParseError("no PE signature")

    coff = e_lfanew + 4
    machine = _u16(data, coff)
    nsections = _u16(data, coff + 2)
    timestamp = _u32(data, coff + 4)
    size_opt = _u16(data, coff + 16)
    characteristics = _u16(data, coff + 18)

    if machine is None or nsections is None or size_opt is None:
        raise ParseError("truncated COFF header")

    pe.machine = machine
    pe.timestamp = timestamp or 0
    pe.characteristics = characteristics or 0

    opt = coff + 20
    magic = _u16(data, opt)
    if magic not in (0x10B, 0x20B):
        raise ParseError(f"bad optional header magic 0x{(magic or 0):04x}")

    pe.is_64bit = magic == 0x20B
    pe.entry_point = _u32(data, opt + 16) or 0
    pe.section_alignment = _u32(data, opt + 32) or 0
    pe.file_alignment = _u32(data, opt + 36) or 0
    pe.size_of_image = _u32(data, opt + 56) or 0
    pe.size_of_headers = _u32(data, opt + 60) or 0
    pe.subsystem = _u16(data, opt + 68) or 0
    pe.dll_characteristics = _u16(data, opt + 70) or 0

    if pe.is_64bit:
        pe.image_base = _u64(data, opt + 24) or 0
        num_dirs_offset = opt + 108
        dirs_offset = opt + 112
    else:
        pe.image_base = _u32(data, opt + 28) or 0
        num_dirs_offset = opt + 92
        dirs_offset = opt + 96

    num_dirs = _u32(data, num_dirs_offset) or 0
    dirs: list[tuple[int, int]] = []
    for index in range(min(num_dirs, 16)):
        rva = _u32(data, dirs_offset + index * 8) or 0
        size = _u32(data, dirs_offset + index * 8 + 4) or 0
        dirs.append((rva, size))

    if nsections > MAX_SECTIONS:
        pe.warnings.append(f"{nsections} sections, capped at {MAX_SECTIONS}")
    if size_opt < (112 if pe.is_64bit else 96):
        pe.warnings.append(f"optional header is only {size_opt} bytes")

    table = opt + size_opt
    for index in range(min(nsections, MAX_SECTIONS)):
        base = table + index * 40
        name_bytes = _read(data, base, 8)
        virtual_size = _u32(data, base + 8)
        virtual_address = _u32(data, base + 12)
        raw_size = _u32(data, base + 16)
        raw_pointer = _u32(data, base + 20)
        section_flags = _u32(data, base + 36)

        if name_bytes is None or virtual_address is None or raw_size is None:
            pe.warnings.append(f"section {index} truncated, stopped reading the table")
            break

        body = _read(data, raw_pointer or 0, raw_size or 0) or b""
        if raw_size and len(body) < raw_size:
            pe.warnings.append(
                f"section {index} claims {raw_size} raw bytes, file has {len(body)}"
            )

        pe.sections.append(
            Section(
                name=name_bytes.rstrip(b"\0").decode("latin-1", "replace"),
                virtual_address=virtual_address,
                virtual_size=virtual_size or 0,
                raw_pointer=raw_pointer or 0,
                raw_size=raw_size or 0,
                characteristics=section_flags or 0,
                _data=body,
            )
        )

    # TODO: data directory 13 is delay-load imports and 9 is TLS callbacks. Both are real signals -
    # malware hides an API behind delay-load because it does not show up in the normal import table,
    # and a TLS callback runs before the entry point, which is a classic hook point. Neither is parsed
    # here, so a sample using either looks cleaner than it is. Four hours of work, no reason not to.
    if dirs:
        pe.exports = _parse_exports(data, pe, dirs[DIR_EXPORT][0])
    if len(dirs) > DIR_IMPORT:
        pe.imports, pe.imports_ordinal_only = _parse_imports(data, pe, dirs[DIR_IMPORT][0])

    return pe


def _parse_imports(
    data: bytes, pe: PE, import_rva: int
) -> tuple[dict[str, list[str]], dict[str, int]]:
    imports: dict[str, list[str]] = {}
    ordinal_only: dict[str, int] = {}

    if not import_rva:
        return imports, ordinal_only

    base = pe.rva_to_offset(import_rva)
    if base is None:
        pe.warnings.append("import directory RVA does not map to a file offset")
        return imports, ordinal_only

    for index in range(MAX_IMPORT_DESCRIPTORS):
        entry = base + index * 20
        chunk = _read(data, entry, 20)
        if chunk is None:
            pe.warnings.append("import directory truncated")
            break
        original_first_thunk, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", chunk)
        if original_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break

        name_offset = pe.rva_to_offset(name_rva)
        dll = "?"
        if name_offset is not None:
            dll = _cstring(data, name_offset) or "?"

        thunk_rva = original_first_thunk or first_thunk
        names, ordinals = _parse_thunks(data, pe, thunk_rva)
        if names:
            imports.setdefault(dll, []).extend(names)
        if ordinals:
            ordinal_only[dll] = ordinal_only.get(dll, 0) + ordinals

    return imports, ordinal_only


def _parse_exports(data: bytes, pe: PE, export_rva: int) -> list[str]:
    if not export_rva:
        return []

    base = pe.rva_to_offset(export_rva)
    if base is None:
        return []

    chunk = _read(data, base, 40)
    if chunk is None:
        return []

    _, _, _, _, _, _, number_of_functions, number_of_names, _, address_of_names, _ = struct.unpack_from(
        "<IIHHIIIIIII", chunk
    )
    if not number_of_names or number_of_names > MAX_EXPORTS:
        if number_of_names > MAX_EXPORTS:
            pe.warnings.append(f"{number_of_names} exports, capped at {MAX_EXPORTS}")
        return []

    names_offset = pe.rva_to_offset(address_of_names)
    if names_offset is None:
        return []

    out: list[str] = []
    for index in range(min(number_of_names, MAX_EXPORTS)):
        name_rva = _u32(data, names_offset + index * 4)
        if not name_rva:
            continue
        offset = pe.rva_to_offset(name_rva)
        if offset is None:
            continue
        name = _cstring(data, offset)
        if name:
            out.append(name)
    return out


def _parse_thunks(data: bytes, pe: PE, thunk_rva: int) -> tuple[list[str], int]:
    names: list[str] = []
    ordinals = 0

    if not thunk_rva:
        return names, ordinals

    base = pe.rva_to_offset(thunk_rva)
    if base is None:
        return names, ordinals

    width = 8 if pe.is_64bit else 4
    ordinal_flag = 1 << (63 if pe.is_64bit else 31)

    for index in range(MAX_THUNKS_PER_DLL):
        offset = base + index * width
        value = _u64(data, offset) if pe.is_64bit else _u32(data, offset)
        if value is None:
            break
        if value == 0:
            break

        if value & ordinal_flag:
            ordinals += 1
            continue

        # the low 31 bits are an RVA to IMAGE_IMPORT_BY_NAME: 2-byte hint, then the name
        name_offset = pe.rva_to_offset(value & 0x7FFFFFFF)
        if name_offset is None:
            continue
        name = _cstring(data, name_offset + 2)  # past the two-byte hint
        if name:
            names.append(name)

    return names, ordinals





