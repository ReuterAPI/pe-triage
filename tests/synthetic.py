"""Builds PE files in memory, so each test controls exactly one property.

Testing a parser against a real binary only tells you it survived that binary. Testing it against a
synth

esised image tells you the field you set is the field it read.
"""

from __future__ import annotations

import struct

PE32 = 0x10B
PE32_PLUS = 0x20B

SCN_CODE = 0x00000020
SCN_INIT_DATA = 0x00000040
SCN_EXEC = 0x20000000
SCN_READ = 0x40000000
SCN_WRITE = 0x80000000

FILE_ALIGN = 0x200


def build(
    *,
    machine: int = 0x8664,
    is_64bit: bool = True,
    entry_point: int = 0x1000,
    image_base: int = 0x140000000,
    timestamp: int = 1_700_000_000,
    characteristics: int = 0x0022,
    sections: list[tuple[str, int, int, int]] | None = None,
    imports: list[tuple[str, list[str]]] | None = None,
    size_of_image_override: int | None = None,
) -> bytes:
    """sections: (name, virtual_address, virtual_size, characteristics)."""
    if sections is None:
        sections = [(".text", 0x1000, 0x200, SCN_CODE | SCN_EXEC | SCN_READ)]

    is_dll = bool(characteristics & 0x2000)
    headers_size = FILE_ALIGN
    raw_cursor = headers_size

    section_blobs: list[bytes] = []
    section_headers: list[bytes] = []
    highest = 0x1000

    for name, va, vsize, flags in sections:
        size = vsize
        blob = bytes((i * 7) & 0xFF for i in range(size))
        section_blobs.append(blob)
        section_headers.append(
            struct.pack(
                "<8sIIIIIIHHI",
                name.encode()[:8].ljust(8, b"\0"),
                vsize,
                va,
                size,
                raw_cursor if size else 0,
                0,
                0,
                0,
                0,
                flags,
            )
        )
        raw_cursor += size
        highest = max(highest, va + vsize)

    body = b"".join(section_blobs)

    size_of_image = size_of_image_override or ((highest + 0xFFF) & ~0xFFF)

    optional = bytearray(0xF0 if is_64bit else 0xE0)
    struct.pack_into("<H", optional, 0, PE32_PLUS if is_64bit else PE32)
    optional[2] = 14  # linker major
    struct.pack_into("<I", optional, 16, entry_point)
    struct.pack_into("<I", optional, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", optional, 36, FILE_ALIGN)
    struct.pack_into("<I", optional, 56, size_of_image)
    struct.pack_into("<I", optional, 60, headers_size)
    struct.pack_into("<H", optional, 68, 3)  # console

    if is_64bit:
        struct.pack_into("<Q", optional, 24, image_base)
        struct.pack_into("<I", optional, 108, 16)
    else:
        struct.pack_into("<I", optional, 28, image_base & 0xFFFFFFFF)
        struct.pack_into("<I", optional, 92, 16)

    dirs_offset = 112 if is_64bit else 96

    payload = body
    import_dir_rva = 0
    import_dir_size = 0

    if imports:
        import_blob, import_rva = _build_imports(imports, is_64bit, base_va=0x2000)
        import_dir_rva = import_rva
        import_dir_size = len(import_blob)
        # append as an extra raw region mapped at its own VA
        appended_va = 0x2000
        payload = payload + import_blob
        import_size = len(import_blob)
        section_headers.append(
            struct.pack(
                "<8sIIIIIIHHI",
                b".idata",
                import_size,
                appended_va,
                import_size,
                raw_cursor,
                0,
                0,
                0,
                0,
                SCN_INIT_DATA | SCN_READ | SCN_WRITE,
            )
        )
        raw_cursor += import_size
        size_of_image = size_of_image_override or (
            (max(highest, appended_va + import_size) + 0xFFF) & ~0xFFF
        )
        struct.pack_into("<I", optional, 56, size_of_image)
        # rebuild the blob so import RVAs match the appended VA
        import_blob, import_rva = _build_imports(imports, is_64bit, base_va=appended_va)
        payload = body + import_blob
        import_dir_rva = import_rva
        import_dir_size = len(import_blob)

    if import_dir_rva:
        struct.pack_into("<II", optional, dirs_offset + 1 * 8, import_dir_rva, import_dir_size)

    coff = struct.pack(
        "<HHIIIHH",
        machine,
        len(section_headers),
        timestamp,
        0,
        0,
        len(optional),
        characteristics,
    )

    nt = b"PE\0\0" + coff + bytes(optional)
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    headers = bytes(dos) + nt + b"".join(section_headers)

    if len(headers) > headers_size:
        raise ValueError(f"headers are {len(headers)} bytes, over the {headers_size} alignment")

    return headers.ljust(headers_size, b"\0") + payload


def _build_imports(
    imports: list[tuple[str, list[str]]], is_64bit: bool, base_va: int
) -> tuple[bytes, int]:
    """Builds an import directory plus its name/thunk tables in one blob at base_va."""
    width = 8 if is_64bit else 4
    thunk_fmt = "<Q" if is_64bit else "<I"

    descriptors_size = (len(imports) + 1) * 20
    region = bytearray(descriptors_size)

    cursor = descriptors_size
    descriptor_patch: list[tuple[int, int, int, int]] = []

    # lay out each DLL's thunks then its name strings
    for index, (dll, names) in enumerate(imports):
        thunk_va = base_va + cursor
        thunk_table = b"".join(
            struct.pack(thunk_fmt, 0) for _ in range(len(names) + 1)
        )
        region += thunk_table
        cursor += len(thunk_table)

        name_rvas = []
        for name in names:
            name_rva = base_va + cursor
            blob = struct.pack("<H", 0) + name.encode() + b"\0"
            if len(blob) % 2:
                blob += b"\0"
            region += blob
            cursor += len(blob)
            name_rvas.append(name_rva)

        dll_rva = base_va + cursor
        dll_blob = dll.encode() + b"\0"
        region += dll_blob
        cursor += len(dll_blob)

        # patch the thunk table now that the names have addresses
        table_offset = thunk_va - base_va
        for position, name_rva in enumerate(name_rvas):
            struct.pack_into(thunk_fmt, region, table_offset + position * width, name_rva)

        struct.pack_into(
            "<IIIII",
            region,
            index * 20,
            thunk_va,  # OriginalFirstThunk
            0,
            0,
            dll_rva,  # Name
            thunk_va,  # FirstThunk
        )
        descriptor_patch.append((index, thunk_va, dll_rva, len(names)))

    return bytes(region), base_va


def truncated(data: bytes, keep: int) -> bytes:
    return data[:keep]


def with_entropy_section(level: str = "high") -> bytes:
    """A .text that is either flat bytes or near-random, for the entropy rule."""
    if level == "high":
        payload = bytes((i * 37 + (i >> 3)) & 0xFF for i in range(4096))
    else:
        payload = bytes(0x90 for _ in range(4096))
    return build(
        sections=[(".text", 0x1000, len(payload), SCN_CODE | SCN_EXEC | SCN_READ)],
    )
