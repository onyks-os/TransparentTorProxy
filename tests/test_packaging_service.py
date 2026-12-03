# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""The shipped ttp.service must stay stoppable whenever `ttp start` leaves a session up.

systemd runs ExecStop only for a unit that started. A `start` that exits non-zero
with the session installed left the unit `failed`, and `systemctl stop ttp` then
removed nothing.
"""

from pathlib import Path

from ttp.evidence import ExitCode

UNIT = (Path(__file__).resolve().parent.parent / "packaging/ttp.service").read_text(encoding="utf-8")


def _values(key: str) -> list[str]:
    return [line.split("=", 1)[1].strip() for line in UNIT.splitlines() if line.startswith(f"{key}=")]


def test_degraded_but_installed_sessions_count_as_started():
    assert _values("SuccessExitStatus") == [f"{ExitCode.UNVERIFIED:d} {ExitCode.NOTIFICATION_FAILED:d}"]


def test_the_unit_still_stops_through_ttp():
    assert _values("ExecStop") == ["/usr/bin/ttp --quiet stop"]


def test_the_unit_points_at_the_documentation():
    assert _values("Documentation") == ["https://onyks-os.github.io/ttp/ man:ttp(1)"]
