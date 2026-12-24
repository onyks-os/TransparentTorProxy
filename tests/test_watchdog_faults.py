# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The in-memory watchdog faults of the chaos VM (#218) do what they claim.

The module only patches; these tests check each patch is dormant until armed
and then produces the failure the chaos sweep expects the watchdog to contain.
"""

from __future__ import annotations

import importlib.util
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import ttp.firewall
from ttp.watchdog import subscriptions, supervisor

MODULE = Path(__file__).parent / "watchdog_faults" / "sitecustomize.py"


@pytest.fixture
def faults(monkeypatch, tmp_path):  # type: ignore[no-untyped-def]
    """The fault module, installed over stand-ins and undone afterwards."""
    monkeypatch.setattr(supervisor, "check_system_integrity", lambda: (None, None))
    monkeypatch.setattr(ttp.firewall, "table_fingerprint", lambda: "fingerprint")
    monkeypatch.setattr(subscriptions.EventSubscriptions, "open", lambda self: None)
    monkeypatch.delenv("TTP_TEST_FAULTS", raising=False)
    spec = importlib.util.spec_from_file_location("ttp_test_faults", MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "TRIGGER_DIR", tmp_path)
    monkeypatch.setattr(module, "POLL_SECONDS", 0.01)
    module.install()
    yield module
    # A fault never armed leaves its thread polling time.sleep for the rest of
    # the run, which advances the fake clocks of later tests: end them here.
    waiting = [t for t in threading.enumerate() if t.name.startswith("ttp-test-fault-")]
    for thread in waiting:
        (tmp_path / thread.name.removeprefix("ttp-test-fault-")).touch()
    for thread in waiting:
        thread.join(5)
        assert not thread.is_alive(), thread.name


def arm(module, name: str) -> None:  # type: ignore[no-untyped-def]
    (module.TRIGGER_DIR / name).touch()


def test_the_module_is_inert_without_its_environment(monkeypatch) -> None:
    original = ttp.firewall.table_fingerprint
    monkeypatch.delenv("TTP_TEST_FAULTS", raising=False)
    spec = importlib.util.spec_from_file_location("ttp_test_faults_inert", MODULE)
    spec.loader.exec_module(importlib.util.module_from_spec(spec))
    assert ttp.firewall.table_fingerprint is original


def test_the_readback_fails_only_once_armed(faults) -> None:
    assert ttp.firewall.table_fingerprint() == "fingerprint"
    arm(faults, "readback_failed")
    assert ttp.firewall.table_fingerprint() is None


def test_the_integrity_check_hangs_only_once_armed(faults, monkeypatch) -> None:
    slept = []
    monkeypatch.setattr(faults.time, "sleep", slept.append)
    assert supervisor.check_system_integrity() == (None, None)
    assert slept == []
    arm(faults, "check_timeout")
    supervisor.check_system_integrity()
    assert slept == [3600]


def _opened() -> subscriptions.EventSubscriptions:
    events = subscriptions.EventSubscriptions()
    events.netlink_socket = MagicMock()
    events._libc = MagicMock()
    events.inotify_fd, events.wd_real, events.wd_link = 7, 1, 2
    subscriptions.EventSubscriptions.open(events)
    return events


def _eventually(condition) -> bool:  # type: ignore[no-untyped-def]
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return False


def test_the_netlink_socket_is_closed_once_armed(faults) -> None:
    events = _opened()
    socket = events.netlink_socket
    time.sleep(0.05)
    socket.close.assert_not_called()
    arm(faults, "netlink_lost")
    assert _eventually(lambda: socket.close.called)


def test_the_inotify_watch_is_lost_and_cannot_come_back(faults) -> None:
    events = _opened()
    arm(faults, "inotify_lost")
    assert _eventually(lambda: events._libc.inotify_rm_watch.called)
    events._libc.inotify_rm_watch.assert_called_with(7, 1)
    events.readd_watch()
    # What the supervisor tests after a lost watch: it must now raise StateError.
    assert events.wd_real < 0 and events.wd_link < 0
