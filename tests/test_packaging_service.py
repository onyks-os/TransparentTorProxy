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


def test_the_stop_timeout_covers_every_service_ttp_stop_waits_for():
    """Killed halfway, `ttp stop` would leave part of the session in place."""
    from ttp.settings import NotificationSettings, WatchdogSettings

    watchdog = max(4 * WatchdogSettings().check_timeout + 2, 42)  # ttp/watchdog/service.py
    tor = 90  # systemd's DefaultTimeoutStopSec: ttp-tor.service sets none
    notifier = NotificationSettings().delivery_timeout
    assert float(_values("TimeoutStopSec")[0]) >= notifier + watchdog + tor + 20


def test_the_session_is_not_stopped_at_shutdown():
    """`ttp stop` opens the host: at shutdown other programs, and the network, are still up."""
    assert _values("DefaultDependencies") == ["no"]
    assert "shutdown.target" not in " ".join(line for line in UNIT.splitlines() if not line.startswith("#"))
    assert _values("Wants") == ["sysinit.target"], "what DefaultDependencies=no takes away"
    for passes_the_stop_on in ("Requires", "BindsTo", "PartOf", "Requisite"):
        assert _values(passes_the_stop_on) == [], "the shutdown stops every target"


def test_an_rpm_upgrade_does_not_restart_the_session():
    """A restart runs `ttp stop`: the host would be in cleartext during an unattended upgrade."""
    spec = (Path(__file__).resolve().parent.parent / "packaging/ttp.spec").read_text(encoding="utf-8")
    assert "with_restart" not in spec
    assert "%systemd_postun ttp.service" in spec
