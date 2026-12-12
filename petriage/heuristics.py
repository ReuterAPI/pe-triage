"""Rules over a parsed PE.

Deliberately not a verdict engine. It reports findings with evidence and a score, because "this file
is malware" is a claim a static heuristic cannot support and shouldn't pretend to. What it can say is
"this file has two sections claiming the same address range", which is a fact about bytes.

Thresholds are named constants so they can be argued with.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .pe import PE, Section

# Named because the numbers matter and somebody will want to disagree with one of them.
ENTROPY_PACKED = 7.2  # bits/byte. compressed or encrypted data sits here
ENTROPY_TRIVIAL_SIZE = 1024  # a tiny section can hit high entropy by having few distinct bytes
FEW_IMPORTS = 5
PLAUSIBLE_YEAR_MIN = 1990
CLOCK_SKEW_SECONDS = 24 * 3600

SEVERITY_WEIGHT = {"high": 40, "medium": 15, "low": 5, "info": 0}

# A single API is not evidence. kernel32 imports all ten of the ones below, because it forwards the
# WinAPI — so any rule that fires on one name calls a system library hostile. I found that out by
# running this on kernel32 and getting 100/100.
#
# What's worth reporting is a combination, because that's what a technique looks like in an import
# table. (required APIs, severity, what the combination is for)
API_COMBOS: list[tuple[tuple[str, ...], str, str]] = [
    (
        ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"),
        "high",
        "classic remote injection: allocate in another process, write, run",
    ),
    (
        ("NtUnmapViewOfSection", "WriteProcessMemory"),
        "medium",
        "process hollowing shape: unmap the target image, then write over it. shell32 does this "
        "legitimately, which is why it is not high",
    ),
    (
        ("QueueUserAPC", "SetThreadContext"),
        "high",
        "thread redirection via APC and a context write",
    ),
    (
        ("URLDownloadToFileA", "ShellExecuteA"),
        "high",
        "download and execute",
    ),
    (
        ("URLDownloadToFileA", "CreateProcessA"),
        "high",
        "download and run",
    ),
    (
        ("VirtualAlloc", "VirtualProtect"),
        "low",
        "allocate then change permissions. ordinary in any JIT or allocator",
    ),
    (
        ("VirtualAlloc", "WriteProcessMemory"),
        "low",
        "allocates and writes into another process, without creating a thread",
    ),
    (
        ("SetWindowsHookExA", "GetProcAddress"),
        "medium",
        "global hook with runtime symbol resolution",
    ),
    (
        ("IsDebuggerPresent", "NtQueryInformationProcess"),
        "info",
        "two independent debugger checks. present in almost every Windows binary",
    ),
    (
        ("LoadLibraryA", "GetProcAddress"),
        "info",
        "runtime symbol resolution — ordinary, listed for context",
    ),
]

# Present in almost everything. Reported once as context and worth no score, because scoring them is
# how you end up flagging notepad.
CONTEXT_APIS = (
    "VirtualAlloc",
    "VirtualProtect",
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "WinExec",
    "ShellExecuteA",
    "CreateProcessA",
    "Sleep",
    "CryptEncrypt",
)


@dataclass
class Finding:
    rule: str
    severity: str
    summary: str
    evidence: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "summary": self.summary,
            "evidence": self.evidence,
        }


@dataclass
class Report:
    path: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        total = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in self.findings)
        return min(100, total)

    @property
    def band(self) -> str:
        score = self.score
        if score == 0:
            return "nothing found"
        if score < 20:
            return "noteworthy"
        if score < 45:
            return "worth a look"
        return "likely hostile"

    def by_severity(self, severity: str) -> list[Finding]:
        return [f for f in self.findings if f.severity == severity]

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "score": self.score,
            "band": self.band,
            "findings": [f.as_dict() for f in self.findings],
        }


def _fmt_rva(rva: int) -> str:
    return f"0x{rva:08x}"


def analyse(pe: PE) -> Report:
    report = Report(path=pe.path)
    add = report.findings.append

    for section in pe.sections:
        _check_section(pe, section, add)
    _check_entry_point(pe, add)
    _check_sections_pairwise(pe, add)
    _check_imports(pe, add)
    _check_headers(pe, add)

    return report


def _check_section(pe: PE, section: Section, add) -> None:
    if section.executable and section.writable:
        add(
            Finding(
                rule="rwx_section",
                severity="high",
                summary=f"section {section.name!r} is both writable and executable",
                evidence={
                    "section": section.name,
                    "permissions": section.perms(),
                    "virtual_address": _fmt_rva(section.virtual_address),
                },
            )
        )

    if section.raw_size >= ENTROPY_TRIVIAL_SIZE and section.entropy >= ENTROPY_PACKED:
        add(
            Finding(
                rule="high_entropy_section",
                severity="medium",
                summary=f"section {section.name!r} has {section.entropy:.2f} bits/byte",
                evidence={
                    "section": section.name,
                    "entropy": round(section.entropy, 3),
                    "threshold": ENTROPY_PACKED,
                    "raw_size": section.raw_size,
                },
            )
        )

    if section.executable and section.writable and section.raw_size == 0:
        add(
            Finding(
                rule="empty_executable_section",
                severity="low",
                summary=f"section {section.name!r} is executable with no file bytes",
                evidence={"section": section.name, "permissions": section.perms()},
            )
        )

    if section.raw_size and section.raw_pointer and section.raw_pointer % max(
        pe.file_alignment or 1, 1
    ) != 0:
        add(
            Finding(
                rule="misaligned_section",
                severity="low",
                summary=f"section {section.name!r} raw data is not file-aligned",
                evidence={
                    "section": section.name,
                    "raw_pointer": hex(section.raw_pointer),
                    "file_alignment": pe.file_alignment,
                },
            )
        )


def _check_entry_point(pe: PE, add) -> None:
    if not pe.entry_point:
        # resource-only DLLs and API set forwarders legitimately have no entry point; ntdll
        # exports everything and runs no user code of its own. Only odd on an executable.
        if not pe.is_dll:
            add(
                Finding(
                    rule="no_entry_point",
                    severity="low",
                    summary="AddressOfEntryPoint is zero on an executable",
                    evidence={"note": "normal for a resource DLL or forwarder, unusual for an EXE"},
                )
            )
        return

    section = pe.entry_section
    if section is None:
        add(
            Finding(
                rule="entry_outside_sections",
                severity="high",
                summary=f"entry point {_fmt_rva(pe.entry_point)} is in no section",
                evidence={"entry_point": _fmt_rva(pe.entry_point)},
            )
        )
        return

    if not section.executable:
        add(
            Finding(
                rule="entry_in_non_executable",
                severity="high",
                summary=f"entry point is inside {section.name!r}, which is not executable",
                evidence={
                    "entry_point": _fmt_rva(pe.entry_point),
                    "section": section.name,
                    "permissions": section.perms(),
                },
            )
        )


def _check_sections_pairwise(pe: PE, add) -> None:
    sections = pe.sections
    for i in range(len(sections)):
        for j in range(i + 1, len(sections)):
            if sections[i].overlaps(sections[j]):
                add(
                    Finding(
                        rule="overlapping_sections",
                        severity="high",
                        summary=f"{sections[i].name!r} and {sections[j].name!r} overlap in memory",
                        evidence={
                            "a": {
                                "name": sections[i].name,
                                "va": _fmt_rva(sections[i].virtual_address),
                                "size": max(sections[i].virtual_size, sections[i].raw_size),
                            },
                            "b": {
                                "name": sections[j].name,
                                "va": _fmt_rva(sections[j].virtual_address),
                                "size": max(sections[j].virtual_size, sections[j].raw_size),
                            },
                        },
                    )
                )


def _check_imports(pe: PE, add) -> None:
    # TODO: used_apis subtracts exports, which fixes the kernel32 false positive and buys a
    # false negative in exchange. A malicious binary that exports VirtualAllocEx — trivial, just add
    # it to a .def — has that API removed from consideration. I don't have a cheap fix. The right one
    # is disassembly: an export is a claim, a call is a fact. Worth knowing the trade is there.
    apis = pe.used_apis

    if not pe.imports and not pe.imports_ordinal_only:
        # API set forwarders and resource DLLs have no imports and are perfectly normal
        severity = "low" if not pe.is_dll else "info"
        add(
            Finding(
                rule="no_imports",
                severity=severity,
                summary="no import directory entries at all",
                evidence={"note": "normal for a resource-only DLL or an API set forwarder"},
            )
        )
        return

    if pe.sections and not pe.is_dll and len(apis) < FEW_IMPORTS:
        add(
            Finding(
                rule="few_imports",
                severity="medium",
                summary=f"only {len(apis)} named imports for an executable",
                evidence={"count": len(apis), "threshold": FEW_IMPORTS, "apis": sorted(apis)},
            )
        )

    if pe.imports_ordinal_only:
        total = sum(pe.imports_ordinal_only.values())
        add(
            Finding(
                rule="ordinal_only_imports",
                severity="info",
                summary=f"{total} imports by ordinal rather than by name",
                evidence={"per_dll": pe.imports_ordinal_only},
            )
        )

    for required, severity, why in API_COMBOS:
        if all(api in apis for api in required):
            add(
                Finding(
                    rule="api_combination",
                    severity=severity,
                    summary=f"{' + '.join(required)}: {why}",
                    evidence={"apis": list(required)},
                )
            )

    present = [api for api in CONTEXT_APIS if api in apis]
    if present:
        add(
            Finding(
                rule="context_apis",
                severity="info",
                summary=f"{len(present)} APIs present that are ordinary alone",
                evidence={"apis": present},
            )
        )

def _check_headers(pe: PE, add) -> None:
    now = int(time.time())
    if pe.timestamp:
        # Reproducible builds put a content hash here, not a time, so a nonsense date is normal on
        # anything built after about 2019. This is context, not a finding.
        if pe.timestamp > now + CLOCK_SKEW_SECONDS:
            add(
                Finding(
                    rule="timestamp_in_future",
                    severity="info",
                    summary="build timestamp is in the future, which usually means it is a build hash",
                    evidence={"timestamp": pe.timestamp},
                )
            )
        elif pe.timestamp < 0 or time.gmtime(pe.timestamp).tm_year < PLAUSIBLE_YEAR_MIN:
            add(
                Finding(
                    rule="timestamp_implausible",
                    severity="info",
                    summary=f"build timestamp reads as {time.gmtime(max(pe.timestamp, 0)).tm_year}, "
                    "usually a build hash rather than a date",
                    evidence={"timestamp": pe.timestamp},
                )
            )

    if pe.sections:
        highest = max(
            s.virtual_address + max(s.virtual_size, s.raw_size) for s in pe.sections
        )
        if pe.size_of_image and pe.size_of_image < highest:
            add(
                Finding(
                    rule="size_of_image_too_small",
                    severity="medium",
                    summary="SizeOfImage is smaller than the last section ends",
                    evidence={
                        "size_of_image": pe.size_of_image,
                        "last_section_ends": _fmt_rva(highest),
                    },
                )
            )

    if pe.is_64bit and pe.machine not in (0x8664, 0xAA64, 0x0200):
        add(
            Finding(
                rule="machine_mismatch",
                severity="low",
                summary=f"optional header is PE32+ but machine is {pe.machine_name}",
                evidence={"machine": pe.machine_name},
            )
        )




