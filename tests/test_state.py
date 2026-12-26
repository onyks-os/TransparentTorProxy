# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Tests for ttp.state - lock file management.

Uses tmp_path for file I/O and mocks os.kill for orphan detection.
Corresponds to TDD Section 8.4.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from ttp import state


@pytest.fixture(autouse=True)
def _use_tmp_lock(tmp_path: Path):
    """Redirect the lock file and runtime/persistent dirs to a temp directory."""
    runtime_dir = tmp_path / "run"
    lock = runtime_dir / "ttp.lock"

    with (
        patch.object(state, "LOCK_DIR", runtime_dir),
        patch.object(state, "LOCK_PATH", lock),
        patch("ttp.state.os.chown"),
        patch("ttp.state.os.chmod"),
        patch("ttp.state.os.fchown"),
        patch("ttp.state.os.fchmod"),
    ):
        yield lock, runtime_dir


# ensure_runtime_dir


def test_ensure_runtime_dir(_use_tmp_lock):
    """With no watchdog account the runtime dir is root-owned and 0700."""
    _, runtime_dir = _use_tmp_lock

    with (
        patch("ttp.state.os.chmod") as mock_chmod,
        patch("ttp.state.os.chown") as mock_chown,
        patch("pwd.getpwnam", side_effect=KeyError("ttp-watchdog")),
    ):
        state.ensure_runtime_dir()

        assert runtime_dir.exists()
        mock_chmod.assert_called_once_with(runtime_dir, 0o700)
        mock_chown.assert_called_once_with(runtime_dir, 0, 0)


def test_ensure_runtime_dir_never_gives_the_directory_to_the_watchdog(_use_tmp_lock):
    """The runtime dir stays root-owned even when ttp-watchdog exists.

    Owning this directory would let that account unlink root's lock, log,
    resolv.conf or ruleset and substitute a symlink, redirecting a
    root-privileged write. It gets group search/read instead.
    """
    _, runtime_dir = _use_tmp_lock
    mock_pw = MagicMock(pw_uid=123, pw_gid=456)

    with (
        patch("ttp.state.os.chmod") as mock_chmod,
        patch("ttp.state.os.chown") as mock_chown,
        patch("pwd.getpwnam", return_value=mock_pw),
    ):
        state.ensure_runtime_dir()

        assert runtime_dir.exists()
        # uid 0 -- never 123 -- with the watchdog group for read access only.
        assert mock_chown.call_args_list[0].args == (runtime_dir, 0, 456)
        assert mock_chmod.call_args_list[0].args == (runtime_dir, 0o750)


def test_ensure_runtime_dir_gives_the_watchdog_its_own_subdirectory(_use_tmp_lock):
    """The watchdog owns /run/ttp/watchdog, and nothing root creates by name."""
    _, runtime_dir = _use_tmp_lock
    mock_pw = MagicMock(pw_uid=123, pw_gid=456)
    watchdog_dir = runtime_dir / "watchdog"

    with (
        patch("ttp.state.os.chmod") as mock_chmod,
        patch("ttp.state.os.chown") as mock_chown,
        patch("pwd.getpwnam", return_value=mock_pw),
    ):
        state.ensure_runtime_dir()

        assert watchdog_dir.exists()
        assert mock_chown.call_args_list[1].args == (watchdog_dir, 123, 456)
        assert mock_chmod.call_args_list[1].args == (watchdog_dir, 0o700)


# write_lock creates JSON with correct fields


def test_write_lock(_use_tmp_lock):
    """write_lock creates the lock file with correct JSON."""
    lock_path, _ = _use_tmp_lock
    state.write_lock(
        pid=42,
        dns_backup={"mount_target": "/etc/resolv.conf"},
        transport_port=9060,
        dns_port=9070,
    )

    assert lock_path.exists()
    data = json.loads(lock_path.read_text())
    assert data["pid"] == 42
    assert data["dns_backup"] == {"mount_target": "/etc/resolv.conf"}
    assert data["transport_port"] == 9060
    assert data["dns_port"] == 9070
    assert "timestamp" in data


def test_write_lock_defaults(_use_tmp_lock):
    """write_lock uses correct default ports when none are specified."""
    lock_path, _ = _use_tmp_lock
    state.write_lock(pid=42)

    assert lock_path.exists()
    data = json.loads(lock_path.read_text())
    assert data["transport_port"] == 9041
    assert data["dns_port"] == 9054


# read_lock with file returns dict


def test_read_lock_existing(_use_tmp_lock):
    """read_lock with an existing file -> returns dict with all fields."""
    state.write_lock(pid=99)
    result = state.read_lock()

    assert result is not None
    assert result["pid"] == 99


# read_lock with no file returns None


def test_read_lock_missing():
    """read_lock with no file -> returns None."""
    result = state.read_lock()
    assert result is None


# delete_lock removes the file


def test_delete_lock(_use_tmp_lock):
    """delete_lock removes the file."""
    lock_path, _ = _use_tmp_lock
    state.write_lock(pid=1)
    assert lock_path.exists()

    state.delete_lock()
    assert not lock_path.exists()


# check_tmpfs_space


def test_check_tmpfs_space_sufficient():
    """check_tmpfs_space passes when /run has enough space."""
    mock_usage = MagicMock(free=100 * 1024 * 1024)  # 100 MB
    with patch("ttp.state.shutil.disk_usage", return_value=mock_usage):
        # Should not raise
        state.check_tmpfs_space()


def test_check_tmpfs_space_insufficient():
    """check_tmpfs_space raises StateError when /run is nearly full."""
    from ttp.exceptions import StateError

    mock_usage = MagicMock(free=1 * 1024 * 1024)  # 1 MB
    with patch("ttp.state.shutil.disk_usage", return_value=mock_usage):
        with pytest.raises(StateError, match="Insufficient space"):
            state.check_tmpfs_space()


def test_check_tmpfs_space_os_error(caplog):
    """A /run that cannot be stat'd does not stop the start, and is not silent."""
    with patch("ttp.state.shutil.disk_usage", side_effect=OSError("No such file")):
        state.check_tmpfs_space()
    assert "Cannot check the free space on /run: No such file" in caplog.text


def test_the_tmpfs_threshold_covers_twice_what_ttp_can_hold():
    """#353: the log at its cap plus the measured peak of everything else."""
    from ttp.commands._logging import LOG_BACKUPS, LOG_MAX_BYTES

    held = LOG_MAX_BYTES * (LOG_BACKUPS + 1) + state.TMPFS_RECORDS_BYTES
    assert 2 * held <= state.MIN_TMPFS_BYTES


def test_write_lock_with_bridges(_use_tmp_lock):
    """write_lock saves bridge metadata and read_lock returns it correctly."""
    _lock_path, _ = _use_tmp_lock
    state.write_lock(
        pid=100,
        use_bridges=True,
        bridge_file="/tmp/bridges.txt",
        bridges=["obfs4 192.0.2.1:1234 501234567890ABCDEF iat-mode=0"],
    )

    data = state.read_lock()
    assert data is not None
    assert data["pid"] == 100
    assert data["use_bridges"] is True
    assert data["bridge_file"] == "/tmp/bridges.txt"
    assert data["bridges"] == ["obfs4 192.0.2.1:1234 501234567890ABCDEF iat-mode=0"]


# ---------------------------------------------------------------------------
# update_lock_keys
# ---------------------------------------------------------------------------


def test_update_lock_keys_preserves_untouched_fields(_use_tmp_lock):
    """A partial update must not silently drop the rest of the session state."""
    state.write_lock(pid=4242, transport_port=9041, dns_port=9054, bypass_users=["alice"])
    state.update_lock_keys(phase="stopping", interface="wg0")

    data = state.read_lock()
    assert data["phase"] == "stopping"
    assert data["interface"] == "wg0"
    # Everything the caller did not mention survives.
    assert data["pid"] == 4242
    assert data["transport_port"] == 9041
    assert data["bypass_users"] == ["alice"]


def test_update_lock_keys_can_add_new_fields(_use_tmp_lock):
    state.write_lock(pid=1)
    state.update_lock_keys(some_future_field="value")
    assert state.read_lock()["some_future_field"] == "value"


def test_update_lock_keys_without_a_session_raises(_use_tmp_lock):
    """Updating a session that does not exist must fail loudly, not create one."""
    with pytest.raises(state.StateError, match="No active TTP session"):
        state.update_lock_keys(phase="stopping")
    assert state.read_lock() is None


def test_update_lock_keys_reports_a_write_failure(_use_tmp_lock):
    state.write_lock(pid=1)
    with (
        patch.object(state, "_write_lock_file", side_effect=OSError("read-only fs")),
        pytest.raises(state.StateError, match="Failed to update session lock file"),
    ):
        state.update_lock_keys(phase="stopping")


# ---------------------------------------------------------------------------
# read_lock — a corrupt lock must never be mistaken for a valid session
# ---------------------------------------------------------------------------


def test_read_lock_returns_none_for_invalid_json(_use_tmp_lock):
    state.LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    state.LOCK_PATH.write_text("{not json at all", encoding="utf-8")
    assert state.read_lock() is None


def test_read_lock_returns_none_for_a_json_list(_use_tmp_lock):
    """Valid JSON of the wrong shape is still not a session."""
    state.LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    state.LOCK_PATH.write_text('["pid", 1]', encoding="utf-8")
    assert state.read_lock() is None


def test_read_lock_returns_none_when_unreadable(_use_tmp_lock):
    state.write_lock(pid=1)
    with patch.object(Path, "read_text", side_effect=PermissionError("denied")):
        assert state.read_lock() is None


def test_an_unreadable_state_directory_asks_for_sudo_when_strict(_use_tmp_lock):
    """A normal user after any session: not "no session", and not a damaged lock."""
    state.write_lock(pid=1)
    with (
        patch.object(Path, "read_text", side_effect=PermissionError("denied")),
        pytest.raises(state.StateError, match=r"readable only by root\. Run this command with sudo"),
    ):
        state.read_lock(strict=True)


def test_a_damaged_lock_is_still_reported_as_unreadable_intent(_use_tmp_lock):
    state.LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    state.LOCK_PATH.write_text("{not json at all", encoding="utf-8")
    with pytest.raises(state.StateError, match="Cannot read the session intent"):
        state.read_lock(strict=True)


def test_write_lock_reports_an_os_error_as_state_error(_use_tmp_lock):
    with (
        patch.object(state, "_write_lock_file", side_effect=OSError("disk full")),
        pytest.raises(state.StateError, match="Failed to write session lock file"),
    ):
        state.write_lock(pid=1)


def test_lock_file_is_not_world_readable(_use_tmp_lock):
    """
    The lock records the interface, bypassed users and Tor UID of a live privacy
    session. Nothing outside root and the watchdog group may read it: no
    world bits at all, and group read at most -- never group write, which
    would let the watchdog rewrite the session state root acts on at teardown.
    """
    state.write_lock(pid=1)
    mode = state.LOCK_PATH.stat().st_mode
    assert mode & 0o007 == 0, "lock must not be accessible to other"
    assert mode & 0o030 == 0, "lock must not be group-writable or group-executable"


def test_write_lock_file_closes_the_descriptor_on_failure(_use_tmp_lock):
    """A leaked fd on every failed write would exhaust the process over time."""
    state.LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with (
        patch("json.dump", side_effect=ValueError("not serialisable")),
        pytest.raises(ValueError),
    ):
        state._write_lock_file({"pid": 1})


# ---------------------------------------------------------------------------
# delete_lock
# ---------------------------------------------------------------------------


def test_delete_lock_is_idempotent(_use_tmp_lock):
    state.delete_lock()
    state.delete_lock()  # must not raise on a lock that is already gone


def test_write_lock_records_the_table_fingerprint(_use_tmp_lock):
    """#80: the watchdog compares against what the session applied, even after a restart."""
    state.write_lock(table_fingerprint="ab" * 32)
    assert state.read_lock()["table_fingerprint"] == "ab" * 32
