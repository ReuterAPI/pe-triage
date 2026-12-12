"""Command line.

    python -m petriage file.exe
    python -m petriage --json file.exe another.dll
    python -m petriage --sections file.exe

Exit code is 0 when nothing was found, 1 when something was, 2 when the file could not be parsed.
That makes it usable in a script without parsing text.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import heuristics, pe

BOLD = "\x1b[1m"
DIM = "\x1b[2m"
RED = "\x1b[31m"
YELLOW = "\x1b[33m"
BLUE = "\x1b[34m"
RESET = "\x1b[0m"

COLOUR = {"high": RED, "medium": YELLOW, "low": BLUE, "info": DIM}


def _use_colour() -> bool:
    return sys.stdout.isatty()


def _c(text: str, colour: str) -> str:
    return f"{colour}{text}{RESET}" if _use_colour() else text


def print_image(image: pe.PE, show_sections: bool) -> None:
    kind = "DLL" if image.is_dll else "EXE"
    print(f"{_c(image.path, BOLD)}")
    print(
        f"  {image.machine_name} {kind}  "
        f"{'PE32+' if image.is_64bit else 'PE32'}  "
        f"{image.size:,} bytes  "
        f"base 0x{image.image_base:x}  entry 0x{image.entry_point:x}"
    )

    if show_sections and image.sections:
        print(f"  {DIM}name      va         virt      raw       perms  entropy{RESET}")
        for section in image.sections:
            print(
                f"  {section.name:<9} 0x{section.virtual_address:08x} "
                f"{section.virtual_size:>9,} {section.raw_size:>9,} "
                f"{section.perms():<6} {section.entropy:>6.2f}"
            )

    if image.imports:
        total = sum(len(v) for v in image.imports.values())
        print(f"  {total} imports from {len(image.imports)} modules")

    for warning in image.warnings:
        print(f"  {_c('warning', YELLOW)}: {warning}")


def print_report(report: heuristics.Report) -> None:
    if not report.findings:
        print(f"  {_c(report.band, DIM)}")
        return

    print(f"  score {report.score}/100  {_c(report.band, BOLD)}")
    ordered = sorted(
        report.findings,
        key=lambda f: (["high", "medium", "low", "info"].index(f.severity), f.rule),
    )
    for finding in ordered:
        tag = _c(finding.severity.upper(), COLOUR.get(finding.severity, ""))
        print(f"    [{tag:<6}] {finding.summary}")
        for key, value in finding.evidence.items():
            if isinstance(value, (list, dict)):
                value = str(value)
            print(f"             {DIM}{key}: {value}{RESET}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="petriage", description="static triage of PE files, from raw bytes"
    )
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--json", action="store_true", help="machine readable output")
    parser.add_argument(
        "--sections", action="store_true", help="print the section table"
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=1,
        help="only exit non-zero at or above this score (default 1)",
    )
    args = parser.parse_args(argv)

    worst = 0
    results = []

    for path in args.files:
        try:
            data = path.read_bytes()
        except OSError as error:
            print(f"{path}: cannot read: {error}", file=sys.stderr)
            worst = max(worst, 2)
            continue

        try:
            image = pe.parse(data, str(path))
        except pe.ParseError as error:
            print(f"{path}: not a PE: {error}", file=sys.stderr)
            worst = max(worst, 2)
            continue

        report = heuristics.analyse(image)
        results.append(report)

        if not args.json:
            print_image(image, args.sections)
            print_report(report)
            print()

        if report.score >= args.min_score:
            worst = max(worst, 1)

    if args.json:
        import json

        print(json.dumps([r.as_dict() for r in results], indent=2))

    return worst


if __name__ == "__main__":
    raise SystemExit(main())
