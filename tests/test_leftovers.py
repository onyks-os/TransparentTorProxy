# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""A failed or interrupted start says what it left on the host (#347)."""

from __future__ import annotations

from unittest.mock import patch

import pytest
import typer

from ttp.commands import leftovers, lifecycle

NAMES = [name for name, _probe, _reason in leftovers.CHECKS]


def _probes(present=(), broken=()):
    """Replace every probe: *present* names report True, *broken* ones raise."""

    def make(name):
        def probe():
            if name in broken:
                raise OSError("nft: permission denied")
            return name in present

        return probe

    return [(name, make(name), reason) for name, _probe, reason in leftovers.CHECKS]


def test_nothing_in_place_gives_no_leftovers():
    with patch.object(leftovers, "CHECKS", _probes()):
        assert leftovers.find_leftovers() == []


def test_a_forced_leftover_is_listed_by_name_with_its_reason():
    with patch.object(leftovers, "CHECKS", _probes(present={"nftables table inet ttp"})):
        found = leftovers.find_leftovers()
    assert [item.name for item in found] == ["nftables table inet ttp"]
    assert "removal failed" in found[0].reason


def test_the_vpn_guard_is_reported_as_kept_on_purpose():
    with patch.object(leftovers, "CHECKS", _probes(present={"VPN guard (table inet ttp_vpn)"})):
        (item,) = leftovers.find_leftovers()
    assert "kept on purpose" in item.reason


def test_a_probe_that_fails_is_never_read_as_absent():
    with patch.object(leftovers, "CHECKS", _probes(broken={"ttp-tor.service"})):
        (item,) = leftovers.find_leftovers()
    assert item.name == "ttp-tor.service"
    assert item.reason.startswith("could not be checked")


def _report(capsys, present=()):
    with (
        patch.object(leftovers, "CHECKS", _probes(present=present)),
        patch.object(leftovers.os, "geteuid", return_value=0),
    ):
        leftovers.report_host_state()
    return capsys.readouterr().out


def test_report_nothing_remains(capsys):
    out = _report(capsys)
    assert "No changes left on this host" in out
    assert "Still in place" not in out


def test_report_lists_each_leftover_and_the_command(capsys):
    out = _report(capsys, present={"nftables table inet ttp", "ttp-tor.service"})
    assert "Still in place on this host" in out
    assert "nftables table inet ttp" in out
    assert "ttp-tor.service" in out
    assert "No changes left" not in out
    assert leftovers.RESTORE in out


def test_report_says_nothing_when_not_root(capsys):
    with patch.object(leftovers.os, "geteuid", return_value=1000), patch.object(leftovers, "find_leftovers") as find:
        leftovers.report_host_state()
    find.assert_not_called()
    assert capsys.readouterr().out == ""


# --- the start wrapper: every failure without a session record ends with one summary ---


def _run_start(body, *, lock=None):
    command = lifecycle.interruptible_start(body)
    with (
        patch.object(lifecycle.state, "read_lock", return_value=lock),
        patch("ttp.commands.leftovers.report_host_state") as report,
        patch.object(lifecycle, "finish_interrupted_start", return_value=1),
    ):
        with pytest.raises(typer.Exit) as exit_info:
            command()
    return exit_info.value.exit_code, report.call_count


@pytest.mark.parametrize("code", [1, 2, 10, 8])
def test_a_failed_start_without_a_session_reports_once(code):
    def body():
        raise typer.Exit(code=code)

    assert _run_start(body) == (code, 1)


def test_an_interrupted_start_reports_once():
    def body():
        raise lifecycle.StartInterrupted(2)

    assert _run_start(body) == (1, 1)


def test_a_start_that_recorded_its_session_adds_no_summary():
    def body():
        raise typer.Exit(code=8)

    assert _run_start(body, lock={"transport_port": 9041}) == (8, 0)


def test_a_successful_exit_adds_no_summary():
    def body():
        raise typer.Exit(code=0)

    assert _run_start(body) == (0, 0)


def test_an_unreadable_lock_counts_as_a_session():
    with patch.object(lifecycle.state, "read_lock", side_effect=lifecycle.state.StateError("bad")):
        assert lifecycle._no_session_recorded() is False


def test_restore_only_ends_with_the_summary():
    from typer.testing import CliRunner

    from ttp.cli import app

    with (
        patch("ttp.commands.stop_restart._require_root"),
        patch("ttp.commands.stop_restart.restore_without_session", return_value=None),
        patch("ttp.commands.leftovers.report_host_state") as report,
    ):
        result = CliRunner().invoke(app, ["stop", "--restore-only"])
    assert result.exit_code == 0
    report.assert_called_once()
