# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The count of planted leaks over the VM jobs (scripts/vm/lifecycle/planted.py, #245)."""

import re
from pathlib import Path

import pytest

from scripts.vm.lifecycle import planted

SCENARIOS = Path(planted.__file__).parent


def _job(directory: Path, name: str, *lines: str) -> None:
    (directory / name).mkdir()
    (directory / name / "results.txt").write_text("".join(f"{line}\n" for line in lines))


def test_every_planted_leak_noticed(tmp_path) -> None:
    _job(tmp_path, "dns", "PASS session: started      exit 0", "PASS planted: names leak      on the wire: libc")
    _job(tmp_path, "heal", "PASS control      yes")
    text, passed = planted.report(planted.planted(tmp_path))
    assert passed
    assert "1 of 1" in text and "| dns | names leak | yes |" in text and "No leak planted: heal." in text


def test_a_planted_leak_that_went_unnoticed_fails(tmp_path) -> None:
    _job(tmp_path, "dns", "PASS planted: one  x", "FAIL planted: two  x")
    text, passed = planted.report(planted.planted(tmp_path))
    assert not passed
    assert "1 of 2" in text and "| dns | two | **NO** |" in text


def test_the_name_ends_before_the_measurement_even_when_it_is_long(tmp_path) -> None:
    scenario = (SCENARIOS / "scenario.py").read_text()
    assert "{name:<44}  {detail}" in scenario, "the separator planted.py relies on"
    name = "planted: a table deleted under the connections leaks"
    _job(tmp_path, "tor", f"PASS {name:<44}  on the wire: 2 FIN")
    assert planted.planted(tmp_path) == {"tor": [(name.removeprefix("planted: "), True)]}


def test_no_planted_leak_at_all_is_not_a_pass(tmp_path) -> None:
    _job(tmp_path, "dns", "PASS session: started  exit 0")
    assert not planted.report(planted.planted(tmp_path))[1]
    assert not planted.report(planted.planted(tmp_path / "missing"))[1]


@pytest.mark.parametrize(
    "scenario",
    [
        "applications",
        "chaos",
        "dns_paths",
        "exceptions",
        "firewall_managers",
        "network_changes",
        "startup",
        "teardown",
        "tor_loss",
        "transitions",
    ],
)
def test_the_scenario_still_plants_a_leak(scenario) -> None:
    """Without one, its green result would say nothing about what it can see."""
    assert re.search(r"\bs\.planted\(", (SCENARIOS / f"{scenario}.py").read_text())
