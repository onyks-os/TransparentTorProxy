"""Fail when branch coverage in coverage.xml falls below its floors.

Usage: coverage_floor.py COVERAGE_XML TOTAL_FLOOR CRITICAL_FLOOR [CRITICAL_PATH...]

The total floor applies to every branch of the package; the critical floor to
the branches of the files named, relative to the package (a path ending in
``/`` names a directory). Floors are percentages. Ratchet: raise a floor when
the measure beats it by 2 points; lower it only with a CHANGELOG entry and the
maintainer's approval.
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET


def branches(root: ET.Element, paths: list[str] | None = None) -> tuple[int, int]:
    """Covered and total branches, of the whole report or only of *paths*."""
    covered = total = 0
    for cls in root.iter("class"):
        name = cls.get("filename", "")
        if paths is not None and not any(name == p or (p.endswith("/") and name.startswith(p)) for p in paths):
            continue
        for line in cls.iter("line"):
            if line.get("branch") == "true":
                hit, of = line.get("condition-coverage", "0% (0/0)").split("(")[1].rstrip(")").split("/")
                covered, total = covered + int(hit), total + int(of)
    return covered, total


def main(argv: list[str]) -> int:
    report, total_floor, critical_floor, *paths = argv
    root = ET.parse(report).getroot()
    failed = False
    for label, floor, (covered, total) in (
        ("total", float(total_floor), branches(root)),
        ("critical modules", float(critical_floor), branches(root, paths)),
    ):
        rate = 100 * covered / total if total else 0.0
        below = rate < floor
        failed |= below
        print(
            f"Branch coverage, {label}: {rate:.2f}% ({covered}/{total}), floor {floor:g}%{' FAILED' if below else ''}"
        )
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
