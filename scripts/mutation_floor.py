#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Check each critical module's mutation score against its floor (#246).

Reads ``mutmut results --all true`` and prints a Markdown table. The score is
killed / (killed + survived), as measured in #237; mutants of modules not
listed here ("not checked") are ignored. Exits 1 when a module is below its
floor or has no mutant at all.

The floors are the scores measured on 2026-12-09 (at or above #237's),
rounded down to 0.1. They only ratchet up: when a module's score rises, raise
its floor to the new score, rounded down, in the same PR.

A survivor is handled in one of three ways: a test on observable behaviour
that kills it; ``# pragma: no mutate`` with the reason on the line, if the
mutant is equivalent; or deleting the code, if it is dead.
"""

import sys
from collections import Counter

FLOORS = {
    "ttp.firewall.builder": 63.3,
    "ttp.firewall.redirected": 84.6,
    "ttp.firewall.emergency": 76.1,
    "ttp.firewall.runner": 52.9,
    "ttp.firewall.verification": 83.6,
    "ttp.watchdog.integrity": 66.9,
    "ttp.watchdog.service": 61.1,
    "ttp.watchdog.supervisor": 48.2,
    "ttp.runtime_records": 76.9,
    "ttp.vpn_guard": 60.3,
    "ttp.tor_config": 61.8,
    "ttp.dns": 64.9,
    "ttp.dns_policy": 72.4,
    "ttp.notifications": 49.8,
}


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


def report(counts: dict[str, Counter[str]]) -> tuple[list[str], bool]:
    rows = ["| module | killed | survived | score | floor | |", "|---|---:|---:|---:|---:|---|"]
    ok = True
    for module, floor in FLOORS.items():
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
    with open(argv[1], encoding="utf-8") as results:
        rows, ok = report(tally(results.readlines()))
    print("\n".join(rows))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
