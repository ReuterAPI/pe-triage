"""Times the parser and the analyser over a directory of real binaries.

    python bench/run.py C:\\Windows\\System32 --limit 400

Reports throughput and the per-file cost at p50 / p95 / p99, because the mean hides the file that
takes 40 ms and that is the one you notice in a scan.
"""

from __future__ import annotations

import argparse
import pathlib
import statistics
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from petriage import heuristics, pe  # noqa: E402


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(len(ordered) * fraction))
    return ordered[index]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=pathlib.Path, nargs="?", default=pathlib.Path(r"C:\Windows\System32"))
    parser.add_argument("--limit", type=int, default=400)
    parser.add_argument("--pattern", default="*.dll")
    args = parser.parse_args()

    files = sorted(args.directory.glob(args.pattern))[: args.limit]
    if not files:
        print(f"no {args.pattern} in {args.directory}", file=sys.stderr)
        return 1

    read_ms: list[float] = []
    parse_ms: list[float] = []
    analyse_ms: list[float] = []
    total_bytes = 0
    parsed = 0
    failed = 0
    scores: list[int] = []

    for path in files:
        start = time.perf_counter()
        try:
            data = path.read_bytes()
        except OSError:
            failed += 1
            continue
        read_ms.append((time.perf_counter() - start) * 1000)

        start = time.perf_counter()
        try:
            image = pe.parse(data, str(path))
        except pe.ParseError:
            failed += 1
            continue
        parse_ms.append((time.perf_counter() - start) * 1000)
        total_bytes += len(data)
        parsed += 1

        start = time.perf_counter()
        report = heuristics.analyse(image)
        analyse_ms.append((time.perf_counter() - start) * 1000)
        scores.append(report.score)

    if not parsed:
        print("nothing parsed", file=sys.stderr)
        return 1

    print(f"{parsed} files, {failed} failed, {total_bytes / 1024 / 1024:.1f} MB total")
    print(f"  mean size      {total_bytes / parsed / 1024:.0f} KB")
    print()
    print("  stage      p50      p95      p99     total")
    for name, samples in (("read", read_ms), ("parse", parse_ms), ("analyse", analyse_ms)):
        total = sum(samples)
        print(
            f"  {name:<9} {percentile(samples, 0.50):6.2f}ms "
            f"{percentile(samples, 0.95):6.2f}ms "
            f"{percentile(samples, 0.99):6.2f}ms "
            f"{total:8.1f}ms"
        )

    combined = [s + a for s, a in zip(parse_ms, analyse_ms)]
    wall = sum(combined)
    print()
    print(f"  parse+analyse total  {wall:.0f} ms for {parsed} files")
    print(f"  throughput           {parsed / (wall / 1000):.0f} files/sec")
    print(f"  megabytes/sec        {total_bytes / 1024 / 1024 / (wall / 1000):.1f} MB/s")
    print()
    print(f"  scores  mean {statistics.mean(scores):.1f}  median {statistics.median(scores):.0f}  max {max(scores)}")
    above = sum(1 for s in scores if s > 0)
    print(f"  {above} of {parsed} files scored above zero ({above / parsed * 100:.1f}%)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
