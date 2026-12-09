# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The mutation floors (#246) fail a module below its floor, and only that."""

from scripts import mutation_floor


def results(module: str, killed: int, survived: int) -> list[str]:
    return [f"    {module}.x_f__mutmut_{i}: killed\n" for i in range(killed)] + [
        f"    {module}.x_f__mutmut_{i}: survived\n" for i in range(killed, killed + survived)
    ]


def every_module_at(killed: int, survived: int) -> list[str]:
    return [line for module in mutation_floor.FLOORS for line in results(module, killed, survived)]


def test_a_module_at_its_floor_passes_and_one_below_fails(tmp_path):
    lines = every_module_at(999, 1)
    path = tmp_path / "results.txt"
    path.write_text("".join(lines))
    assert mutation_floor.main(["", str(path)]) == 0

    path.write_text("".join(lines + results("ttp.firewall.builder", 0, 9000)))
    assert mutation_floor.main(["", str(path)]) == 1


def test_a_module_without_mutants_fails():
    counts = mutation_floor.tally(every_module_at(999, 1)[1000:])
    rows, ok = mutation_floor.report(counts)
    assert not ok
    assert "**below**" in rows[2]


def test_dns_and_dns_policy_are_counted_apart():
    counts = mutation_floor.tally(results("ttp.dns_policy", 3, 1))
    assert counts["ttp.dns_policy"]["killed"] == 3
    assert not counts["ttp.dns"]


def test_unlisted_modules_and_other_statuses_are_ignored():
    counts = mutation_floor.tally(
        ["    ttp.cli.x_main__mutmut_1: not checked\n", "    ttp.dns.x_f__mutmut_1: timeout\n"]
    )
    rows, _ = mutation_floor.report(counts)
    assert all(not c["killed"] and not c["survived"] for c in counts.values())
    assert len(rows) == 2 + len(mutation_floor.FLOORS)
