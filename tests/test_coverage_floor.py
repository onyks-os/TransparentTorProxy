"""scripts/coverage_floor.py: branch floors over a canned coverage.xml."""

import importlib.util
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "coverage_floor", Path(__file__).resolve().parents[1] / "scripts/coverage_floor.py"
)
assert _spec and _spec.loader
coverage_floor = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(coverage_floor)

# 3/4 branches in the critical file, 1/4 in the other: 50 % in total, 75 % critical.
REPORT = """<?xml version="1.0" ?>
<coverage><packages><package><classes>
<class filename="firewall/builder.py"><lines>
<line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/>
<line number="2" hits="1" branch="true" condition-coverage="100% (2/2)"/>
<line number="3" hits="1"/>
</lines></class>
<class filename="ux.py"><lines>
<line number="1" hits="1" branch="true" condition-coverage="25% (1/4)"/>
</lines></class>
</classes></package></packages></coverage>
"""


@pytest.mark.parametrize(
    ("total", "critical", "code"),
    [("50", "75", 0), ("51", "75", 1), ("50", "76", 1)],
)
def test_each_floor_fails_only_below_its_own_measure(tmp_path: Path, total: str, critical: str, code: int) -> None:
    report = tmp_path / "coverage.xml"
    report.write_text(REPORT)
    assert coverage_floor.main([str(report), total, critical, "firewall/"]) == code


def test_a_path_names_a_file_exactly_and_a_directory_by_its_slash(tmp_path: Path) -> None:
    report = tmp_path / "coverage.xml"
    report.write_text(REPORT)
    root = coverage_floor.ET.parse(report).getroot()
    assert coverage_floor.branches(root, ["firewall/builder.py"]) == (3, 4)
    assert coverage_floor.branches(root, ["firewall/"]) == (3, 4)
    assert coverage_floor.branches(root, ["firewall"]) == (0, 0)
