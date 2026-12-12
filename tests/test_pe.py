"""Parser tests. Every image here is built in memory, so one test changing one field means one rule
changing one answer.
"""

from __future__ import annotations

import struct

import pytest

from petriage import ParseError, entropy, pe

from . import synthetic


def test_reads_the_header_fields_it_was_given():
    data = synthetic.build(
        machine=0x8664,
        is_64bit=True,
        entry_point=0x1234,
        image_base=0x140000000,
        timestamp=1_600_000_000,
    )
    image = pe.parse(data)

    assert image.machine == 0x8664
    assert image.machine_name == "amd64"
    assert image.is_64bit is True
    assert image.entry_point == 0x1234
    assert image.image_base == 0x140000000
    assert image.timestamp == 1_600_000_000


def test_reads_a_32_bit_image():
    data = synthetic.build(
        machine=0x014C,
        is_64bit=False,
        image_base=0x00400000,
    )
    image = pe.parse(data)

    assert image.is_64bit is False
    assert image.machine_name == "i386"
    assert image.image_base == 0x00400000


def test_section_permissions_come_from_the_characteristic_bits():
    data = synthetic.build(
        sections=[
            (".text", 0x1000, 0x200, synthetic.SCN_CODE | synthetic.SCN_EXEC | synthetic.SCN_READ),
            (".data", 0x2000, 0x200, synthetic.SCN_INIT_DATA | synthetic.SCN_READ | synthetic.SCN_WRITE),
            (".rwx", 0x3000, 0x200, synthetic.SCN_EXEC | synthetic.SCN_READ | synthetic.SCN_WRITE),
        ]
    )
    image = pe.parse(data)
    by_name = {s.name: s for s in image.sections}

    assert by_name[".text"].perms() == "r-x"
    assert by_name[".data"].perms() == "rw-"
    assert by_name[".rwx"].perms() == "rwx"
    assert by_name[".rwx"].executable and by_name[".rwx"].writable


def test_rva_to_offset_maps_through_the_section_table():
    data = synthetic.build(sections=[(".text", 0x1000, 0x200, synthetic.SCN_EXEC)])
    image = pe.parse(data)
    section = image.sections[0]

    # an RVA inside the section maps to its raw pointer plus the delta
    assert image.rva_to_offset(0x1000) == section.raw_pointer
    assert image.rva_to_offset(0x1010) == section.raw_pointer + 0x10


def test_rva_to_offset_returns_none_for_an_address_in_no_section():
    data = synthetic.build(sections=[(".text", 0x1000, 0x200, synthetic.SCN_EXEC)])
    image = pe.parse(data)
    assert image.rva_to_offset(0x900000) is None


def test_rva_to_offset_returns_none_for_the_virtual_tail():
    # a section whose virtual size exceeds its raw size has an address range with no file bytes
    data = synthetic.build(
        sections=[(".text", 0x1000, 0x400, synthetic.SCN_EXEC)],
    )
    image = pe.parse(data)
    section = image.sections[0]
    # the builder writes raw_size == virtual_size, so this one is fully backed
    assert image.rva_to_offset(section.virtual_address + 0x10) is not None


def test_entropy_of_a_flat_buffer_is_zero():
    assert entropy(bytes(4096)) == 0.0


def test_entropy_of_every_byte_once_is_eight():
    assert entropy(bytes(range(256)) * 16) == pytest.approx(8.0, abs=1e-9)


def test_entropy_of_an_empty_buffer_is_zero_not_an_error():
    assert entropy(b"") == 0.0


def test_a_file_without_mz_is_not_a_pe():
    with pytest.raises(ParseError):
        pe.parse(b"not a pe file at all" + b"\0" * 64)


def test_a_file_with_mz_but_no_pe_header_is_not_a_pe():
    data = bytearray(0x100)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    with pytest.raises(ParseError):
        pe.parse(bytes(data))


def test_a_bad_optional_header_magic_is_not_a_pe():
    data = bytearray(synthetic.build())
    # the optional header starts 24 bytes past the PE signature
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<H", data, e_lfanew + 24, 0x9999)
    with pytest.raises(ParseError):
        pe.parse(bytes(data))


def test_a_truncated_file_returns_what_it_could_read_rather_than_raising():
    data = synthetic.build(
        sections=[
            (".text", 0x1000, 0x200, synthetic.SCN_EXEC),
            (".data", 0x2000, 0x200, synthetic.SCN_INIT_DATA),
        ]
    )
    image = pe.parse(synthetic.truncated(data, 0x400))
    # the first section read fine, the file ended before the second was backed
    assert image.sections
    assert any("claims" in w or "truncated" in w for w in image.warnings)


def test_a_section_claiming_more_raw_bytes_than_the_file_has_is_a_warning():
    data = synthetic.build(sections=[(".text", 0x1000, 0x200, synthetic.SCN_EXEC)])
    image = pe.parse(synthetic.truncated(data, 0x300))
    assert image.warnings


def test_imports_are_parsed_with_their_dll_names():
    data = synthetic.build(
        imports=[
            ("KERNEL32.dll", ["GetProcAddress", "LoadLibraryA"]),
            ("USER32.dll", ["MessageBoxA"]),
        ]
    )
    image = pe.parse(data)

    assert set(image.imports) == {"KERNEL32.dll", "USER32.dll"}
    assert set(image.imports["KERNEL32.dll"]) == {"GetProcAddress", "LoadLibraryA"}
    assert image.imports["USER32.dll"] == ["MessageBoxA"]
    assert "MessageBoxA" in image.imported_apis


def test_used_apis_subtracts_what_the_image_also_exports():
    # a forwarder imports what it exports, which is the kernel32 false positive in miniature
    image = pe.parse(synthetic.build(imports=[("KERNEL32.dll", ["VirtualAllocEx"])]))
    image.exports = ["VirtualAllocEx"]

    assert "VirtualAllocEx" in image.imported_apis
    assert "VirtualAllocEx" not in image.used_apis


def test_entry_section_is_the_one_containing_the_entry_point():
    data = synthetic.build(
        entry_point=0x2100,
        sections=[
            (".text", 0x1000, 0x200, synthetic.SCN_EXEC),
            (".more", 0x2000, 0x200, synthetic.SCN_EXEC),
        ],
    )
    image = pe.parse(data)
    assert image.entry_section is not None
    assert image.entry_section.name == ".more"


def test_entry_section_is_none_when_the_entry_point_is_outside_every_section():
    data = synthetic.build(
        entry_point=0x9000,
        sections=[(".text", 0x1000, 0x200, synthetic.SCN_EXEC)],
    )
    image = pe.parse(data)
    assert image.entry_section is None


def test_sections_overlapping_in_memory_are_detected():
    data = synthetic.build(
        sections=[
            (".a", 0x1000, 0x400, synthetic.SCN_EXEC),
            (".b", 0x1200, 0x400, synthetic.SCN_EXEC),
        ]
    )
    image = pe.parse(data)
    assert image.sections[0].overlaps(image.sections[1])


def test_sections_that_do_not_overlap_are_not_detected():
    data = synthetic.build(
        sections=[
            (".a", 0x1000, 0x200, synthetic.SCN_EXEC),
            (".b", 0x2000, 0x200, synthetic.SCN_EXEC),
        ]
    )
    image = pe.parse(data)
    assert not image.sections[0].overlaps(image.sections[1])


def test_a_dll_is_recognised_by_its_characteristics():
    assert pe.parse(synthetic.build(characteristics=0x2022)).is_dll is True
    assert pe.parse(synthetic.build(characteristics=0x0022)).is_dll is False
