# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Teardown never depends on the watchdog package importing.

`ttp stop` once raised before tearing anything down, because the watchdog
package failed to import on a host without one of its dependencies. Whatever
breaks that import, the rules, the DNS overlay and the lock still go.
"""

from __future__ import annotations

import sys
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

import ttp
from ttp.cli import app
from ttp.commands import lifecycle

runner = CliRunner()


@pytest.fixture(autouse=True)
def private_runtime(tmp_path, monkeypatch):
    import os

    from ttp import state

    runtime = tmp_path / "runtime"
    runtime.mkdir()
    monkeypatch.setattr(state, "LOCK_DIR", runtime)
    monkeypatch.setattr(state, "LOCK_PATH", runtime / "session")
    monkeypatch.setattr(state, "ensure_runtime_dir", lambda: None)
    monkeypatch.setattr(state, "_watchdog_uid_or_root", os.getuid)
    monkeypatch.setattr(state, "_watchdog_gid", os.getgid)
    monkeypatch.setattr(state.os, "fchown", lambda *args: None)


def _without_the_watchdog_package(monkeypatch):
    """Make `from ttp import watchdog` raise, as a missing dependency would."""
    monkeypatch.delattr(ttp, "watchdog", raising=False)
    monkeypatch.setitem(sys.modules, "ttp.watchdog", None)


def test_do_stop_tears_down_when_the_watchdog_cannot_be_imported(monkeypatch):
    _without_the_watchdog_package(monkeypatch)
    with (
        patch("ttp.state.read_lock", return_value={"pid": 1, "tor_uid": 107}),
        patch("ttp.commands.lifecycle.firewall") as firewall,
        patch("ttp.commands.lifecycle.tor_install"),
        patch("ttp.commands.lifecycle.dns") as dns,
        patch("ttp.commands.lifecycle.resolve_optional", return_value=None),
        patch("ttp.state.delete_lock") as delete_lock,
    ):
        lifecycle.do_stop()

    firewall.destroy_rules.assert_called_once()
    dns.restore_dns.assert_called_once()
    delete_lock.assert_called_once()


def test_restore_only_tears_down_when_the_watchdog_cannot_be_imported(monkeypatch):
    _without_the_watchdog_package(monkeypatch)
    with (
        patch("os.geteuid", return_value=0),
        patch("ttp.cli._setup_logging"),
        patch("ttp.state.read_lock", return_value=None),
        patch("ttp.tor_install.stop_tor_service"),
        patch("ttp.firewall.destroy_rules") as destroy_rules,
        patch("ttp.dns.restore_dns"),
        patch("ttp.state.delete_lock") as delete_lock,
    ):
        result = runner.invoke(app, ["stop", "--restore-only"])

    assert result.exit_code == 0, result.output
    destroy_rules.assert_called_once()
    delete_lock.assert_called_once()
