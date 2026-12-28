#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Leaks planted by the VM jobs, and how many of them were noticed (#245).

    python3 scripts/vm/lifecycle/planted.py DIRECTORY

DIRECTORY holds one folder per job, each with its results.txt. Prints a Markdown
table, for the run's summary page. Exits non-zero if a planted leak went unnoticed,
or if no job planted any. The ruleset's own planted leaks are counted by
tests/test_nse_rules.py (#244).
"""

from __future__ import annotations

import sys
from pathlib import Path


def planted(directory: Path) -> dict[str, list[tuple[str, bool]]]:
    """Per job, each planted leak and whether it was noticed. A job with none has an empty list."""
    jobs: dict[str, list[tuple[str, bool]]] = {}
    for results in sorted(directory.rglob("results.txt")):
        rows = jobs.setdefault(results.relative_to(directory).parts[0], [])
        for line in results.read_text().splitlines():
            outcome, _, rest = line.partition(" ")
            # The detail, after the name, is what one run measured.
            name = rest.partition("  ")[0]
            if name.startswith("planted: "):
                rows.append((name.removeprefix("planted: "), outcome == "PASS"))
    return jobs


def report(jobs: dict[str, list[tuple[str, bool]]]) -> tuple[str, bool]:
    """The table, and whether every planted leak was noticed."""
    faults = [(job, *fault) for job, rows in jobs.items() for fault in rows]
    noticed = sum(seen for _job, _name, seen in faults)
    lines = [f"**Planted leaks noticed by the VM jobs: {noticed} of {len(faults)}**", ""]
    lines += ["| Job | Planted leak | Noticed |", "| :--- | :--- | :--- |"]
    lines += [f"| {job} | {name} | {'yes' if seen else '**NO**'} |" for job, name, seen in faults]
    if none := [job for job, rows in jobs.items() if not rows]:
        lines += ["", f"No leak planted: {', '.join(none)}."]
    return "\n".join(lines), bool(faults) and noticed == len(faults)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    text, passed = report(planted(Path(sys.argv[1])))
    print(text)
    raise SystemExit(0 if passed else 1)
