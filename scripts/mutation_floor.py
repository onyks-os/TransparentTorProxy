#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Check each critical module's mutation score against its floor (#246).

    mutation_floor.py RESULTS [MODULE...]   check these modules, or all of them
    mutation_floor.py --list                their names
    mutation_floor.py --changed < FILES     those a list of changed files touches, as JSON

Reads ``mutmut results --all true`` and prints a Markdown table. The score is
killed / (killed + survived), as measured in #237; mutants of modules not
listed here ("not checked") are ignored. Exits 1 when a module is below its
floor or has no mutant at all.

The floors are the scores measured on 2026-12-28,
rounded down to 0.1. They only ratchet up: when a module's score rises, raise
its floor to the new score, rounded down, in the same PR.

A survivor is handled in one of three ways: a test on observable behaviour
that kills it; ``# pragma: no mutate`` with the reason on the line, if the
mutant is equivalent; or deleting the code, if it is dead.
"""

import json
import sys
from collections import Counter
from collections.abc import Collection

FLOORS = {
    "ttp.firewall.builder": 66.0,
    "ttp.firewall.redirected": 86.2,
    "ttp.firewall.emergency": 83.9,
    "ttp.firewall.runner": 57.3,
    "ttp.firewall.verification": 83.6,
    "ttp.watchdog.integrity": 68.8,
    "ttp.watchdog.service": 62.1,
    "ttp.watchdog.supervisor": 48.2,
    "ttp.runtime_records": 78.3,
    "ttp.vpn_guard": 60.3,
    "ttp.tor_config": 71.1,
    "ttp.dns": 65.0,
    "ttp.dns_policy": 72.4,
    "ttp.notifications": 55.3,
}


#: A change to one of these can move any score.
MACHINERY = ("scripts/mutation_floor.py", ".github/workflows/mutation.yml", "make/python.mk")


def touched(files: Collection[str]) -> list[str]:
    """The modules whose source is among *files*; all of them if the machinery is."""
    if set(MACHINERY) & set(files):
        return list(FLOORS)
    paths = {module: module.replace(".", "/") for module in FLOORS}
    return [m for m, path in paths.items() if any(f == f"{path}.py" or f.startswith(f"{path}/") for f in files)]


def module_of(mutant: str) -> str | None:
    """Return the floor module *mutant* belongs to: the longest dotted prefix."""
    matches = [m for m in FLOORS if mutant.startswith(m + ".")]
    return max(matches, key=len) if matches else None


def tally(lines: list[str]) -> dict[str, Counter[str]]:
    counts: dict[str, Counter[str]] = {m: Counter() for m in FLOORS}
    for line in lines:
        name, sep, status = line.strip().rpartition(": ")
        module = module_of(name) if sep else None
        if module:
            counts[module][status] += 1
    return counts


def report(counts: dict[str, Counter[str]], modules: Collection[str] = tuple(FLOORS)) -> tuple[list[str], bool]:
    rows = ["| module | killed | survived | score | floor | |", "|---|---:|---:|---:|---:|---|"]
    ok = True
    for module in modules:
        floor = FLOORS[module]
        killed, survived = counts[module]["killed"], counts[module]["survived"]
        checked = killed + survived
        score = 100 * killed / checked if checked else 0.0
        passed = checked > 0 and score >= floor
        ok &= passed
        rows.append(
            f"| `{module}` | {killed} | {survived} | {score:.1f} % | {floor:.1f} % | {'ok' if passed else '**below**'} |"
        )
    return rows, ok


def main(argv: list[str]) -> int:
    if argv[1] == "--list":
        print(*FLOORS)
        return 0
    if argv[1] == "--changed":
        print(json.dumps(touched(sys.stdin.read().splitlines())))
        return 0
    with open(argv[1], encoding="utf-8") as results:
        rows, ok = report(tally(results.readlines()), argv[2:] or tuple(FLOORS))
    print("\n".join(rows))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
