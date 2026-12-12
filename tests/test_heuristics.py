"""Heuristic tests. Each one builds an image that trips exactly one rule, so a failure names the rule.

The calibration tests at the bottom are the ones that matter most: they run against real Windows
binaries and assert the false-positive rate. That is what stops the rules drifting into nonsense.
"""

from __future__ import annotations

import pathlib

import pytest

from petriage import heuristics, pe

from . import synthetic

SYSTEM32 = pathlib.Path(r"C:\Windows\System32")

R = synthetic.SCN_READ
W = synthetic.SCN_WRITE
X = synthetic.SCN_EXEC
CODE = synthetic.SCN_CODE


def rules(report) -> set[str]:
    return {f.rule for f in report.findings}


# --- one rule each -----------------------------------------------------------------------------------


def test_rwx_section_is_high():
    image = pe.parse(
        synthetic.build(sections=[(".text", 0x1000, 0x200, CODE | X | R | W)]),
    )
    report = heuristics.analyse(image)
    assert "rwx_section" in rules(report)
    assert any(f.severity == "high" for f in report.findings if f.rule == "rwx_section")


def test_high_entropy_section_is_reported_with_its_value():
    data = synthetic.build(sections=[(".packed", 0x1000, 4096, R)])
    image = pe.parse(data)
    # the builder writes an arithmetic ramp, which is not high entropy; force the section data
    image.sections[0]._data = bytes(range(256)) * 16
    report = heuristics.analyse(image)
    finding = next(f for f in report.findings if f.rule == "high_entropy_section")
    assert finding.evidence["entropy"] == pytest.approx(8.0, abs=1e-6)


def test_a_small_high_entropy_section_is_not_reported():
    data = synthetic.build(sections=[(".tiny", 0x1000, 64, R)])
    image = pe.parse(data)
    image.sections[0]._data = bytes(range(64))
    report = heuristics.analyse(image)
    assert "high_entropy_section" not in rules(report)


def test_entry_point_outside_every_section_is_high():
    image = pe.parse(
        synthetic.build(entry_point=0x9000, sections=[(".text", 0x1000, 0x200, CODE | X | R)]),
    )
    report = heuristics.analyse(image)
    assert "entry_outside_sections" in rules(report)


def test_entry_point_in_a_non_executable_section_is_high():
    image = pe.parse(
        synthetic.build(entry_point=0x1000, sections=[(".data", 0x1000, 0x200, R | W)]),
    )
    report = heuristics.analyse(image)
    assert "entry_in_non_executable" in rules(report)


def test_entry_point_zero_on_a_dll_is_not_a_finding():
    image = pe.parse(
        synthetic.build(entry_point=0, characteristics=0x2022, sections=[(".rsrc", 0x1000, 0x200, R)]),
    )
    report = heuristics.analyse(image)
    assert "no_entry_point" not in rules(report)


def test_entry_point_zero_on_an_executable_is_low():
    image = pe.parse(synthetic.build(entry_point=0, characteristics=0x0022))
    report = heuristics.analyse(image)
    finding = next(f for f in report.findings if f.rule == "no_entry_point")
    assert finding.severity == "low"


def test_overlapping_sections_are_high():
    image = pe.parse(
        synthetic.build(
            sections=[
                (".a", 0x1000, 0x400, CODE | X | R),
                (".b", 0x1200, 0x400, R),
            ]
        ),
    )
    report = heuristics.analyse(image)
    assert "overlapping_sections" in rules(report)


def test_size_of_image_smaller_than_the_last_section_is_medium():
    image = pe.parse(
        synthetic.build(
            sections=[(".text", 0x1000, 0x2000, CODE | X | R)],
            size_of_image_override=0x1000,
        ),
    )
    report = heuristics.analyse(image)
    assert "size_of_image_too_small" in rules(report)


def test_no_imports_on_an_executable_is_not_high():
    image = pe.parse(synthetic.build(characteristics=0x0022))
    report = heuristics.analyse(image)
    finding = next(f for f in report.findings if f.rule == "no_imports")
    assert finding.severity == "low"


def test_no_imports_on_a_dll_is_only_context():
    image = pe.parse(synthetic.build(characteristics=0x2022))
    report = heuristics.analyse(image)
    finding = next(f for f in report.findings if f.rule == "no_imports")
    assert finding.severity == "info"


# --- combinations ------------------------------------------------------------------------------------


def test_the_injection_triple_is_high():
    image = pe.parse(
        synthetic.build(
            imports=[
                (
                    "KERNEL32.dll",
                    ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
                )
            ]
        ),
    )
    report = heuristics.analyse(image)
    finding = next(f for f in report.findings if f.rule == "api_combination")
    assert finding.severity == "high"
    assert report.score >= 40


def test_one_api_from_a_combination_is_not_enough():
    image = pe.parse(synthetic.build(imports=[("KERNEL32.dll", ["VirtualAllocEx"])]))
    report = heuristics.analyse(image)
    assert "api_combination" not in rules(report)


def test_virtualalloc_plus_virtualprotect_is_only_low_because_everything_has_it():
    image = pe.parse(
        synthetic.build(imports=[("KERNEL32.dll", ["VirtualAlloc", "VirtualProtect"])]),
    )
    report = heuristics.analyse(image)
    finding = next(f for f in report.findings if f.rule == "api_combination")
    assert finding.severity == "low"


def test_an_exported_api_does_not_count_as_used():
    # the kernel32 case: a forwarder imports what it exports
    data = synthetic.build(
        imports=[
            ("KERNEL32.dll", ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"])
        ]
    )
    image = pe.parse(data)
    image.exports = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
    report = heuristics.analyse(image)
    assert "api_combination" not in rules(report)


# --- the gap I have not fixed ------------------------------------------------------------------------
#
# .rsrc is where this breaks. A resource section is mostly zeroes with a few dense blocks in it, and
# entropy() averages the whole section, so the dense block disappears into the padding. A packed
# payload dropped into a resource reads exactly like an ordinary resource section.
#
# Marked xfail rather than skipped so it stays visible in the run summary. When one of these starts
# passing, the fix landed and the marker comes off.


@pytest.mark.xfail(reason="whole-section entropy averages away a dense block inside .rsrc")
def test_a_dense_block_inside_rsrc_is_seen():
    data = synthetic.build(sections=[(".rsrc", 0x1000, 262144, R)])
    image = pe.parse(data)
    # 256 KB of padding with ~64 KB of dense bytes in the middle: the payload hides in the average
    image.sections[0]._data = bytes(196608) + bytes(range(256)) * 256 + bytes(0)
    report = heuristics.analyse(image)
    assert "high_entropy_section" in rules(report)


@pytest.mark.xfail(reason="delay-load imports are not parsed, so a hidden API is invisible")
def test_an_api_hidden_behind_delay_load_is_seen():
    # data directory 13. Nothing reads it, so the import never appears and no rule can fire.
    # This is a placeholder for the work, not a test of the parser.
    assert False, "delay-load imports: not parsed"


# --- scoring -----------------------------------------------------------------------------------------


def test_a_clean_image_scores_zero():
    # a plausible small executable: enough imports that the "few imports" rule stays quiet
    image = pe.parse(
        synthetic.build(
            imports=[
                (
                    "KERNEL32.dll",
                    [
                        "GetModuleHandleA",
                        "ExitProcess",
                        "Sleep",
                        "CloseHandle",
                        "GetLastError",
                        "SetLastError",
                    ],
                )
            ]
        ),
    )
    report = heuristics.analyse(image)
    assert rules(report) == {"context_apis"}, f"unexpected findings: {rules(report)}"
    assert report.score == 0
    assert report.band == "nothing found"


def test_the_score_is_capped_at_one_hundred():
    image = pe.parse(
        synthetic.build(
            entry_point=0x9000,
            sections=[
                (".a", 0x1000, 0x400, X | W),
                (".b", 0x1200, 0x400, X | W),
            ],
        )
    )
    report = heuristics.analyse(image)
    assert report.score <= 100


def test_bands_move_with_the_score():
    assert heuristics.Report(path="x", findings=[]).band == "nothing found"
    low = heuristics.Report(path="x", findings=[heuristics.Finding("a", "low", "s")])
    assert low.band == "noteworthy"


def test_a_report_serialises_to_json_safe_values():
    image = pe.parse(synthetic.build(sections=[(".text", 0x1000, 0x200, CODE | X | R | W)]))
    payload = heuristics.analyse(image).as_dict()

    assert isinstance(payload["score"], int)
    assert isinstance(payload["findings"], list)
    for finding in payload["findings"]:
        assert set(finding) == {"rule", "severity", "summary", "evidence"}


# --- calibration against real binaries ---------------------------------------------------------------
#
# These are the tests that keep the rules honest. If a rule starts firing on system libraries, the
# number below moves and this fails. The thresholds are deliberately loose — this is a heuristic, and
# pretending it scores zero on everything is how you end up with a tool nobody trusts.

CALIBRATION = [
    "kernel32.dll",
    "notepad.exe",
    "calc.exe",
    "wininet.dll",
    "shell32.dll",
    "user32.dll",
    "ntdll.dll",
    "advapi32.dll",
    "ws2_32.dll",
    "mspaint.exe",
]

MAX_ACCEPTED = 25  # shell32 wraps NtUnmapViewOfSection legitimately, and that is the worst case


@pytest.mark.parametrize("name", CALIBRATION)
def test_a_real_system_binary_does_not_score_like_malware(name):
    path = SYSTEM32 / name
    if not path.exists():
        pytest.skip(f"{name} not on this machine")
    image = pe.parse(path.read_bytes(), str(path))
    report = heuristics.analyse(image)
    assert report.score <= MAX_ACCEPTED, (
        f"{name} scored {report.score}: "
        + ", ".join(f"{f.rule}({f.severity})" for f in report.findings)
    )

