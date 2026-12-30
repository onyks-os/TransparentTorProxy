# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Tests for ttp.watchdog - session integrity daemon and auto-healing.

All system interactions (systemctl, nft, state lock, dns, firewall) are fully mocked.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from ttp import watchdog as wd
from ttp.exceptions import TorError
from ttp.paths import resolve
from ttp.settings import Settings
from ttp.watchdog import service

FP = "f" * 64
SESSION = {"table_fingerprint": FP}


@pytest.fixture(autouse=True)
def _the_applied_table_is_live():
    """The live table is the recorded one unless a test says otherwise (#80)."""
    with patch("ttp.firewall.table_fingerprint", return_value=FP):
        yield


@pytest.fixture
def temp_watchdog_path(tmp_path: Path):
    """Patch the volatile systemd unit path to point to a temporary file."""
    temp_file = tmp_path / "run" / "systemd" / "system" / "ttp-watchdog.service"
    with (
        patch("ttp.watchdog.service.WATCHDOG_SERVICE_PATH", temp_file),
        patch("ttp.watchdog.WATCHDOG_SERVICE_PATH", temp_file),
        patch(
            "ttp.state.read_lock",
            return_value={"session_id": "12345678-1234-1234-1234-123456789abc", "settings": Settings().snapshot()},
        ),
        patch("ttp.watchdog.service.session_store"),
        patch("ttp.state._write_lock_file"),
        patch("ttp.session_safety.emergency_latched", return_value=False),
    ):
        yield temp_file


@pytest.fixture(autouse=True)
def mock_resolv_conf():
    original_read_text = Path.read_text

    def mock_read_text(self, *args, **kwargs):
        if "resolv.conf" in str(self):
            return "nameserver 127.0.0.1"
        return original_read_text(self, *args, **kwargs)

    with patch("pathlib.Path.read_text", mock_read_text):
        yield


@pytest.fixture(autouse=True)
def mock_netlink_and_inotify():
    # Mock socket.socket
    mock_sock = MagicMock()
    with (
        patch("socket.socket", return_value=mock_sock),
        patch("select.select") as mock_select,
        patch("ctypes.CDLL") as mock_cdll,
        patch("ctypes.util.find_library", return_value="libc.so.6"),
        patch("os.set_blocking"),
        patch("os.read", return_value=b""),
    ):
        mock_select.return_value = ([], [], [])

        mock_libc = MagicMock()
        mock_libc.inotify_init.return_value = 999
        mock_libc.inotify_add_watch.return_value = 1
        mock_libc.inotify_rm_watch.return_value = 0
        mock_cdll.return_value = mock_libc

        yield


# 1. _write_watchdog_service_unit
def test_write_watchdog_service_unit(temp_watchdog_path):
    """_write_watchdog_service_unit writes a valid systemd unit to the volatile directory."""
    wd._write_watchdog_service_unit()
    assert temp_watchdog_path.exists()
    content = temp_watchdog_path.read_text(encoding="utf-8")
    assert "[Unit]" in content
    assert "Description=TTP Session Watchdog & Killswitch" in content
    assert "ExecStart=" in content
    assert "ttp.cli watchdog run" in content


# 2. start_watchdog
@patch("subprocess.run")
@patch("ttp.state.update_lock_keys")
def test_start_watchdog_success(mock_update, mock_run, temp_watchdog_path):
    """start_watchdog writes the unit, starts it and confirms it is up."""
    mock_run.return_value = MagicMock(stdout="ActiveState=active\nMainPID=12345\n", returncode=0)

    with patch("ttp.watchdog.service.watchdog_observation", return_value={"value": "healthy", "pid": 12345}):
        wd.start_watchdog()

    assert temp_watchdog_path.exists()
    mock_update.assert_called_once_with(watchdog_requested=True)


@patch("subprocess.run")
@patch("ttp.state.update_lock_keys")
def test_start_watchdog_does_not_record_a_unit_that_did_not_stay_up(mock_update, mock_run, temp_watchdog_path):
    """`systemctl start` returning 0 is not evidence the daemon is running.

    On a Type=simple unit it returns as soon as the main process is forked.
    Recording "active" on that alone made `ttp status` report a watchdog that
    had already exited.
    """
    mock_run.return_value = MagicMock(stdout="ActiveState=failed\nMainPID=0\n", returncode=0)

    with pytest.raises(TorError, match="not ready and healthy"):
        wd.start_watchdog()

    mock_update.assert_called_once_with(watchdog_requested=True)


@patch("subprocess.run", side_effect=Exception("systemd error"))
def test_start_watchdog_failure(mock_run, temp_watchdog_path):
    """start_watchdog raises TorError if any systemctl call fails."""
    with pytest.raises(TorError, match="Required watchdog unavailable"):
        wd.start_watchdog()


# 3. stop_watchdog
@patch("subprocess.run")
@patch("ttp.state.update_lock_keys")
def test_stop_watchdog(mock_update, mock_run, temp_watchdog_path):
    """stop_watchdog stops the service, unlinks the unit file and reloads systemd."""
    # Write a dummy unit first
    temp_watchdog_path.parent.mkdir(parents=True, exist_ok=True)
    temp_watchdog_path.write_text("dummy", encoding="utf-8")
    assert temp_watchdog_path.exists()

    wd.stop_watchdog()

    assert not temp_watchdog_path.exists()
    assert mock_run.call_count == 2
    mock_update.assert_not_called()


# 4. check_system_integrity
@patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf")
@patch("ttp.dns._is_mount_point", return_value=True)
@patch("subprocess.run")
@patch("ttp.tor_control.get_controller")
@patch("ttp.state.read_lock", return_value=SESSION)
def test_check_system_integrity_healthy(_lock, mock_get_ctrl, mock_run, mock_is_mount):
    """check_system_integrity returns (None, None) when all systems are healthy."""
    # Mock nftables ruleset to contain filter_out
    mock_run.return_value = MagicMock(stdout="table inet ttp {\n  chain filter_out {}\n}\n", returncode=0)

    # Mock Tor controller: supports context manager protocol for the 'with ctrl:' block
    mock_ctrl = MagicMock()
    mock_ctrl.__enter__ = lambda s: s
    mock_ctrl.__exit__ = MagicMock(return_value=False)
    mock_get_ctrl.return_value = mock_ctrl

    comp, err = wd.check_system_integrity()

    assert comp is None
    assert err is None
    mock_is_mount.assert_called_once()
    # Verify active Tor query was performed
    mock_ctrl.get_info.assert_called_once_with("status/bootstrap-phase")


@patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf")
@patch("ttp.dns._is_mount_point", return_value=False)
def test_check_system_integrity_dns_failure(mock_is_mount):
    """check_system_integrity detects when DNS resolv.conf overlay is unmounted."""
    comp, err = wd.check_system_integrity()
    assert comp == "dns"
    assert "resolv.conf overlay mount has been unmounted" in err


@patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf")
@patch("ttp.dns._is_mount_point", return_value=True)
@patch("subprocess.run")
@patch("ttp.tor_control.get_controller", return_value=None)
@patch("ttp.state.read_lock", return_value=SESSION)
def test_check_system_integrity_tor_socket_inactive_service(_lock, mock_get_ctrl, mock_run, mock_is_mount):
    """check_system_integrity detects when Tor socket is closed and systemd service is inactive."""

    # nftables: OK
    # Tor service: inactive
    def run_side_effect(args, **kwargs):
        if args[0] == resolve("nft"):
            return MagicMock(stdout="table inet ttp {\n  chain filter_out {}\n}\n", returncode=0)
        elif args[0] == resolve("systemctl") and "is-active" in args:
            return MagicMock(stdout="inactive\n", returncode=0)
        return MagicMock(returncode=0)

    mock_run.side_effect = run_side_effect

    comp, err = wd.check_system_integrity()
    assert comp == "tor"
    assert "inactive/stopped" in err


_ASKED = {"capture_output": True, "text": True, "check": False, "timeout": 10}


@pytest.mark.parametrize("answer", ["active", "inactive", "failed", ""])
@pytest.mark.parametrize(
    ("unit", "component", "message"),
    [
        ("ttp-tor", "tor", "Tor systemd service is inactive/stopped"),
        ("systemd-resolved", "dns", "systemd-resolved systemd service is inactive/stopped"),
    ],
)
def test_integrity_asks_systemd_about_the_unit_it_depends_on(unit, component, message, answer) -> None:
    """Without Tor's control socket, and with resolved in use, each unit is asked by its own name."""
    others = "active\n"
    with (
        patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf"),
        patch("ttp.dns._is_mount_point", return_value=True),
        patch("ttp.state.read_lock", return_value={"dns_backup": {"systemd_resolved": True}, **SESSION}),
        patch("ttp.firewall.read_counters", return_value={}),
        patch("ttp.tor_control.get_controller", return_value=None),
        patch("pathlib.Path.exists", autospec=True, return_value=True) as exists,
        patch("subprocess.run") as run,
    ):
        run.side_effect = lambda args, **_: MagicMock(stdout=f"{answer}\n" if args[-1] == unit else others)
        result = wd.check_system_integrity()
    assert result == ((None, None) if answer == "active" else (component, message))
    assert Path("/run/systemd/resolved.conf.d/ttp.conf") in [call.args[0] for call in exists.call_args_list]
    asked = [call for call in run.call_args_list if call.args[0][-1] == unit]
    assert [(call.args[0], call.kwargs) for call in asked] == [([resolve("systemctl"), "is-active", unit], _ASKED)]


@patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf")
@patch("ttp.dns._is_mount_point", return_value=True)
@patch("subprocess.run")
@patch("ttp.tor_control.get_controller")
@patch("ttp.state.read_lock", return_value=SESSION)
def test_check_system_integrity_tor_unresponsive(_lock, mock_get_ctrl, mock_run, mock_is_mount):
    """check_system_integrity detects when Tor socket exists but get_info fails (stale/dead Tor)."""
    mock_run.return_value = MagicMock(stdout="table inet ttp {\n  chain filter_out {}\n}\n", returncode=0)

    # Simulate a stale socket: get_info raises an exception inside the 'with' block
    mock_ctrl = MagicMock()
    mock_ctrl.__enter__ = lambda s: s
    mock_ctrl.__exit__ = MagicMock(return_value=False)
    mock_ctrl.get_info.side_effect = Exception("Socket closed")
    mock_get_ctrl.return_value = mock_ctrl

    comp, err = wd.check_system_integrity()
    assert comp == "tor"
    assert "unresponsive" in err


# 5. attempt_auto_healing
@patch(
    "ttp.state.read_lock",
    return_value={"transport_port": 9041, "dns_port": 9054},
)
def test_attempt_auto_healing_dns(mock_read):
    """attempt_auto_healing('dns') returns False (fail-closed, auto-healing skipped)."""
    result = wd.attempt_auto_healing("dns")
    assert result is False


@patch(
    "ttp.state.read_lock",
    return_value={
        "transport_port": 9080,
        "dns_port": 9090,
        "allow_root": True,
        "lan_bypass": False,
    },
)
def test_attempt_auto_healing_firewall(mock_read):
    """attempt_auto_healing('firewall') returns False (fail-closed, auto-healing skipped)."""
    result = wd.attempt_auto_healing("firewall")
    assert result is False


@patch(
    "ttp.state.read_lock",
    return_value={
        "pid": 1234,
        "transport_port": 9080,
        "dns_port": 9090,
        "use_bridges": True,
        "bridges": ["obfs4 192.0.2.1:1234"],
    },
)
@patch("subprocess.run")
def test_attempt_auto_healing_tor(mock_run, mock_read):
    """attempt_auto_healing('tor') restarts the systemd 'ttp-tor.service' service."""
    mock_run.return_value = MagicMock(returncode=0)
    order: list[str] = []
    mock_run.side_effect = lambda *a, **k: order.append("restart") or MagicMock(returncode=0)
    with (
        patch("ttp.firewall.block_tor_ports", side_effect=lambda t, d: order.append(f"block {t} {d}") or [7, 8]),
        patch("ttp.firewall.unblock_tor_ports", side_effect=lambda h: order.append(f"unblock {h}")),
    ):
        result = wd.attempt_auto_healing("tor")
    assert result is True
    mock_run.assert_called_once_with(
        [resolve("systemctl"), "restart", "ttp-tor.service"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    # Tor's ports are free during the restart: the redirect to them is blocked.
    assert order == ["block 9080 9090", "restart", "unblock [7, 8]"]


@patch("ttp.state.read_lock", return_value={"pid": 1234})
@patch("subprocess.run", return_value=MagicMock(returncode=1, stderr="Unit not found"))
def test_a_failed_tor_restart_keeps_the_default_ports_blocked(mock_run, mock_read, caplog):
    """An old lock names no port: the defaults are blocked, and stay so without Tor."""
    with patch("ttp.firewall.block_tor_ports") as block, patch("ttp.firewall.unblock_tor_ports") as unblock:
        assert wd.attempt_auto_healing("tor") is False
    block.assert_called_once_with(9041, 9054)
    unblock.assert_not_called()
    assert "Watchdog: Failed to restart Tor service: Unit not found" in caplog.text


# 6. trigger_emergency_killswitch
def test_trigger_emergency_killswitch():
    """The alert adapter delegates to the verified coordinator, without broadcasts."""
    with (
        patch("ttp.watchdog.alerts.state.read_lock", return_value={"session_id": "s"}),
        patch("ttp.watchdog.alerts.request_emergency") as contain,
        patch("subprocess.run") as run,
    ):
        wd.trigger_emergency_killswitch("firewall", "nftables table deleted")
    assert contain.call_args.args[1].component == "firewall"
    run.assert_not_called()


def test_killswitch_still_isolates_without_notification_tools():
    """Containment delegation has no dependency on GUI executables."""
    with (
        patch("ttp.watchdog.alerts.state.read_lock", return_value={"session_id": "s"}),
        patch("ttp.watchdog.alerts.request_emergency") as contain,
        patch("shutil.which", side_effect=AssertionError("GUI lookup forbidden")),
    ):
        wd.trigger_emergency_killswitch("dns", "overlay unmounted")
    contain.assert_called_once()


# Runtime loop behavior is covered by test_supervision_contract.py.


# 8. Diagnostic helper tests and loop suspension


@patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf")
@patch("ttp.dns._is_mount_point", return_value=True)
@patch("ttp.tor_control.get_controller")
@patch("ttp.state.read_lock")
@patch("subprocess.run")
@patch("pathlib.Path.exists")
def test_check_system_integrity_systemd_resolved_healthy(
    mock_exists, mock_run, mock_read_lock, mock_get_ctrl, mock_is_mount
):
    """check_system_integrity returns (None, None) when systemd-resolved is active, config exists, and service is active."""
    mock_read_lock.return_value = {"dns_backup": {"systemd_resolved": True}, **SESSION}

    # Path.exists needs to return True for /run/systemd/resolved.conf.d/ttp.conf
    mock_exists.return_value = True

    # subprocess.run needs to handle:
    # 1. nft list table inet ttp
    # 2. systemctl is-active systemd-resolved
    def mock_run_cmd(args, **kwargs):
        if resolve("nft") in args:
            return MagicMock(stdout="table inet ttp {\n  chain filter_out {}\n}\n", returncode=0)
        if "systemd-resolved" in args:
            return MagicMock(stdout="active\n", returncode=0)
        return MagicMock(returncode=0)

    mock_run.side_effect = mock_run_cmd

    mock_ctrl = MagicMock()
    mock_ctrl.__enter__ = lambda s: s
    mock_ctrl.__exit__ = MagicMock(return_value=False)
    mock_get_ctrl.return_value = mock_ctrl

    comp, err = wd.check_system_integrity()
    assert comp is None
    assert err is None


@patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf")
@patch("ttp.dns._is_mount_point", return_value=True)
@patch("ttp.state.read_lock")
@patch("pathlib.Path.exists", return_value=False)
def test_check_system_integrity_systemd_resolved_missing_config(mock_exists, mock_read_lock, mock_is_mount):
    """check_system_integrity returns error if systemd-resolved was active on startup but config file is missing."""
    mock_read_lock.return_value = {"dns_backup": {"systemd_resolved": True}}

    comp, err = wd.check_system_integrity()
    assert comp == "dns"
    assert "systemd-resolved drop-in configuration file has been deleted" in err


@patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf")
@patch("ttp.dns._is_mount_point", return_value=True)
@patch("ttp.state.read_lock")
@patch("subprocess.run")
@patch("pathlib.Path.exists")
def test_check_system_integrity_systemd_resolved_inactive_service(mock_exists, mock_run, mock_read_lock, mock_is_mount):
    """check_system_integrity returns error if systemd-resolved service is inactive/stopped."""
    mock_read_lock.return_value = {"dns_backup": {"systemd_resolved": True}}
    mock_exists.return_value = True

    def mock_run_cmd(args, **kwargs):
        if "systemd-resolved" in args:
            return MagicMock(stdout="inactive\n", returncode=0)
        return MagicMock(returncode=0)

    mock_run.side_effect = mock_run_cmd

    comp, err = wd.check_system_integrity()
    assert comp == "dns"
    assert "systemd-resolved systemd service is inactive/stopped" in err


def test_sanitize_alert_text():
    """_sanitize_alert_text removes control characters and ANSI escape sequences."""
    text_with_ansi = "\x1b[31mError!\x1b[0m \n\r\tTest"
    sanitized = wd._sanitize_alert_text(text_with_ansi)
    assert sanitized == "Error! Test"


def test_trigger_emergency_killswitch_sanitization(caplog):
    """Untrusted component details cannot inject terminal control sequences."""
    with (
        patch("ttp.watchdog.alerts.state.read_lock", return_value={"session_id": "s"}),
        patch("ttp.watchdog.alerts.request_emergency") as contain,
    ):
        wd.trigger_emergency_killswitch("dns\x1b[31m", "unmounted\r\n")
    assert contain.call_args.args[1].component == "dns"
    assert "\x1b" not in caplog.text


# ---------------------------------------------------------------------------
# resolv.conf content: the DNS leak the mount check cannot see
# ---------------------------------------------------------------------------
#
# The mount check above answers "is there an overlay". These answer "does the
# overlay still say what it said at `start`" - and they were uncovered, which
# left the module's only actual *leak* detector untested. A `nameserver
# 8.8.8.8` in a live session means every lookup on the host is going straight
# to Google outside Tor, while the mount is present and the ruleset is intact.


def _dns_content_env(resolv_text: str):
    from contextlib import ExitStack

    stack = ExitStack()
    stack.enter_context(patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf"))
    stack.enter_context(patch("ttp.dns._is_mount_point", return_value=True))
    stack.enter_context(patch("ttp.state.read_lock", return_value=None))

    original_read_text = Path.read_text

    def read_text(self, *args, **kwargs):
        if "resolv.conf" in str(self):
            return resolv_text
        return original_read_text(self, *args, **kwargs)

    stack.enter_context(patch("pathlib.Path.read_text", read_text))
    return stack


def test_integrity_detects_a_non_local_nameserver():
    """The DNS leak this module exists to catch, and it had no test.

    The overlay is mounted and the ruleset is intact; only the file's contents
    changed. NetworkManager rewriting resolv.conf on a DHCP renew produces
    exactly this, with no other symptom.
    """
    with _dns_content_env("nameserver 127.0.0.1\nnameserver 8.8.8.8\n"):
        comp, err = wd.check_system_integrity()

    assert comp == "dns"
    assert "points to non-local resolver: 8.8.8.8" in err


def test_integrity_accepts_both_loopback_families():
    """`::1` is as local as `127.0.0.1` and must not read as a leak.

    `apply_dns` writes both when the host supports IPv6, so rejecting `::1`
    would make every dual-stack session fail its first integrity tick.
    """
    with (
        _dns_content_env("nameserver 127.0.0.1\nnameserver ::1\n"),
        patch("subprocess.run", return_value=MagicMock(stdout="", returncode=0)),
        patch("ttp.tor_control.get_controller", return_value=None),
    ):
        comp, _ = wd.check_system_integrity()

    # Not a DNS verdict; the tor fallback decides the rest and is not the point.
    assert comp != "dns"


def test_integrity_detects_an_empty_resolv_conf():
    """A mounted overlay with no nameservers resolves nothing at all.

    Distinct from the case above and worth its own message: nothing leaks, but
    the session is broken, and the operator needs to know which of the two it
    is.
    """
    with _dns_content_env("# Generated by TTP\n"):
        comp, err = wd.check_system_integrity()

    assert comp == "dns"
    assert "no nameservers configured" in err


def test_integrity_reports_an_unreadable_resolv_conf_rather_than_assuming_it_is_fine():
    """An unreadable resolv.conf is a violation, not a pass.

    This is the #26 failure mode in miniature: the check cannot observe the
    file, and the only safe reading of that is "cannot verify", which the
    watchdog escalates. Swallowing it would let a session continue on an
    overlay nobody can inspect.
    """
    with (
        patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf"),
        patch("ttp.dns._is_mount_point", return_value=True),
        patch("ttp.state.read_lock", return_value=None),
        patch("pathlib.Path.read_text", side_effect=PermissionError("denied")),
    ):
        comp, err = wd.check_system_integrity()

    assert comp == "dns"
    assert "Failed to read/verify resolv.conf" in err


# ---------------------------------------------------------------------------
# Auto-healing: every failure must return False
# ---------------------------------------------------------------------------
#
# The FSM turns `False` into a killswitch and `True` into "carry on". So a
# healing path that returned True after failing would leave the FSM believing a
# component it never repaired is healthy - the session stays up, unmonitored in
# practice, with Tor down. Fail-open by way of a return value.


@patch("ttp.state.read_lock", return_value=None)
def test_auto_healing_refuses_to_heal_without_a_lock(mock_read):
    """No lock means no session to repair, and nothing to repair it from.

    The healing commands are parameterised by the lock. Running them against a
    default that was never the session's configuration would apply a *different*
    ruleset than the one the operator started, which is worse than not healing.
    """
    assert wd.attempt_auto_healing("tor") is False


@patch("ttp.state.read_lock", return_value={"pid": 1234})
@patch("subprocess.run")
def test_auto_healing_returns_false_when_the_tor_restart_fails(mock_run, mock_read, caplog):
    """`systemctl restart` exiting non-zero must not be reported as healed."""
    import logging

    mock_run.return_value = MagicMock(returncode=1, stderr="Job for ttp-tor.service failed")

    with caplog.at_level(logging.ERROR, logger="ttp"):
        result = wd.attempt_auto_healing("tor")

    assert result is False
    assert "Failed to restart Tor service" in caplog.text
    assert "Job for ttp-tor.service failed" in caplog.text


@patch("ttp.state.read_lock", return_value={"pid": 1234})
@patch("subprocess.run")
def test_auto_healing_reports_a_nonzero_exit_with_no_stderr(mock_run, mock_read, caplog):
    """systemctl can fail silently; the exit code is then the only evidence.

    The message falls back to the exit code so the log is never just
    "Failed to restart Tor service: " with nothing after it.
    """
    import logging

    mock_run.return_value = MagicMock(returncode=5, stderr="")

    with caplog.at_level(logging.ERROR, logger="ttp"):
        assert wd.attempt_auto_healing("tor") is False

    assert "Exit code 5" in caplog.text


@patch("ttp.state.read_lock", return_value={"pid": 1234})
@patch("subprocess.run", side_effect=OSError("systemctl not found"))
def test_auto_healing_returns_false_when_the_healing_command_cannot_run(mock_run, mock_read, caplog):
    """An exception from the healing attempt is a failure to heal, not a crash.

    This runs on the watchdog's own thread. An escaping exception would kill the
    monitor loop, leaving the session unwatched with no killswitch and no log
    line tying the two together - so the handler converts it into the `False`
    the FSM knows how to act on.
    """
    import logging

    with caplog.at_level(logging.ERROR, logger="ttp"):
        result = wd.attempt_auto_healing("tor")

    assert result is False
    assert "Auto-healing failed for 'tor'" in caplog.text
    assert "systemctl not found" in caplog.text


# ---------------------------------------------------------------------------
# Link state: telling "the network is down" from "TTP is broken"
# ---------------------------------------------------------------------------
#
# `inotify.py` consults both of these before acting on a violation. If they
# report a healthy link while the cable is out, the watchdog attributes an
# ordinary outage to tampering and killswitches a host whose only problem was
# Wi-Fi. The two failure paths below were the uncovered ones.


# ---------------------------------------------------------------------------
# The generated unit and the daemon entrypoint must agree on who may run it.
# ---------------------------------------------------------------------------


def test_watchdog_run_is_allowed_as_the_watchdog_account() -> None:
    """The unit drops to ttp-watchdog, so the entrypoint must accept that uid.

    Requiring euid 0 here made the daemon exit 1 before its first iteration on
    every packaged install, while `ttp watchdog status` still reported ACTIVE.
    """
    from typer.testing import CliRunner

    from ttp.cli import app

    with (
        patch("ttp.commands._validation.os.geteuid", return_value=964),
        patch("pwd.getpwnam", return_value=MagicMock(pw_uid=964)),
        patch("ttp.watchdog.supervisor.run_supervisor") as loop,
    ):
        result = CliRunner().invoke(app, ["watchdog", "run"])

    assert result.exit_code == 0, result.output
    loop.assert_called_once()


def test_watchdog_run_still_refuses_an_unrelated_unprivileged_user() -> None:
    """The guard is narrowed, not removed.

    `ttp watchdog run` drives the FSM's auto-heal and killswitch paths, so an
    arbitrary local user must not be able to start one by hand.
    """
    from typer.testing import CliRunner

    from ttp.cli import app

    with (
        patch("ttp.commands._validation.os.geteuid", return_value=1000),
        patch("pwd.getpwnam", return_value=MagicMock(pw_uid=964)),
        patch("ttp.watchdog.supervisor.run_supervisor") as loop,
    ):
        result = CliRunner().invoke(app, ["watchdog", "run"])

    assert result.exit_code == 1
    loop.assert_not_called()


def test_generated_unit_hardening_matches_what_the_docs_claim() -> None:
    """NoNewPrivileges is documented for the watchdog; emit it.

    StartLimit* is set too: with RestartSec=3 the stock 10s/5-start limiter is
    never reached, so a daemon that cannot start would restart every few
    seconds for the whole session instead of ending up visibly `failed`.
    """
    with (
        patch("pwd.getpwnam", return_value=MagicMock(pw_uid=964, pw_gid=964)),
        patch("ttp.watchdog.service.WATCHDOG_SERVICE_PATH") as path,
    ):
        service._write_watchdog_service_unit()

    unit = path.write_text.call_args.args[0]
    assert "User=ttp-watchdog" in unit
    assert "NoNewPrivileges=yes" in unit
    sections = _unit_sections(unit)
    # systemd reads the start limiter from [Unit] only; in [Service] it logs
    # "Unknown key" and ignores it, so the loop this guards against came back.
    assert sections["Unit"].get("StartLimitIntervalSec") == ["60"]
    assert sections["Unit"].get("StartLimitBurst") == ["5"]
    assert "StartLimitIntervalSec" not in sections["Service"]
    assert "StartLimitBurst" not in sections["Service"]


def _unit_sections(unit: str) -> dict[str, dict[str, list[str]]]:
    """A systemd unit as {section: {key: [values]}}; keys may repeat, so no configparser."""
    sections: dict[str, dict[str, list[str]]] = {}
    current = None
    for line in unit.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1], {})
        elif "=" in line and current is not None:
            key, value = line.split("=", 1)
            current.setdefault(key, []).append(value)
    return sections


@pytest.mark.parametrize("has_user", [True, False], ids=["dedicated-user", "root"])
def test_stopping_tor_does_not_stop_the_watchdog_that_should_restart_it(has_user: bool) -> None:
    """The watchdog must outlive the Tor unit it exists to heal.

    `Requires=ttp-tor.service` propagates a stop: `systemctl stop ttp-tor` took
    the watchdog down with it, silently, and Tor stayed dead - observed in the
    lifecycle VM, with the session table left standing and nothing healing it.
    `Wants=` keeps the start ordering without the stop. `ttp stop` stops the
    watchdog itself before Tor, so nothing is left running after a session.
    """
    lookup = MagicMock(pw_uid=964, pw_gid=964) if has_user else KeyError("ttp-watchdog")
    with (
        patch("pwd.getpwnam", side_effect=[lookup] if has_user else lookup),
        patch("ttp.watchdog.service.WATCHDOG_SERVICE_PATH") as path,
    ):
        service._write_watchdog_service_unit()

    unit = _unit_sections(path.write_text.call_args.args[0])["Unit"]
    for binding in ("Requires", "BindsTo", "PartOf", "Requisite"):
        assert not any("ttp-tor" in v for v in unit.get(binding, [])), f"{binding}= ties the watchdog's life to Tor's"
    assert any("ttp-tor.service" in v for v in unit.get("Wants", []))
    assert any("ttp-tor.service" in v for v in unit.get("After", []))


# ---------------------------------------------------------------------------
# watchdog_liveness: the probe must fail safe.
# ---------------------------------------------------------------------------


def test_watchdog_liveness_never_upgrades_a_recorded_value_when_it_cannot_probe() -> None:
    """An unprobeable unit is reported inactive, not "whatever the lock said"."""
    with (
        patch("ttp.watchdog.service.watchdog_observation", return_value={"value": "unknown"}),
        patch("ttp.state.update_lock_keys") as update,
    ):
        assert service.watchdog_liveness() == (False, None)

    update.assert_not_called()


def test_watchdog_liveness_repairs_a_stale_lock() -> None:
    """A dead unit rewrites the lock, so the next reader sees the truth."""
    with (
        patch("ttp.watchdog.service.watchdog_observation", return_value={"value": "unavailable"}),
        patch("ttp.state.update_lock_keys") as update,
    ):
        assert service.watchdog_liveness() == (False, None)

    update.assert_not_called()


def test_watchdog_liveness_refreshes_the_pid_after_a_systemd_restart() -> None:
    """Only start wrote watchdog_pid, so a restarted daemon showed a stale PID."""
    with (
        patch("ttp.watchdog.service.watchdog_observation", return_value={"value": "healthy", "pid": 5555}),
        patch("ttp.state.update_lock_keys") as update,
    ):
        assert service.watchdog_liveness() == (True, 5555)

    update.assert_not_called()


def test_watchdog_liveness_survives_a_lock_that_cannot_be_written() -> None:
    """Repairing the lock is best effort; reporting the truth is not."""
    with (
        patch("ttp.watchdog.service.watchdog_observation", return_value={"value": "healthy", "pid": 42}),
        patch("ttp.state.update_lock_keys", side_effect=RuntimeError("no lock")),
    ):
        assert service.watchdog_liveness() == (True, 42)


def test_generated_unit_omits_the_drop_when_the_account_is_absent() -> None:
    """Without the account there is nothing to drop to, so no User= is emitted."""
    with (
        patch("pwd.getpwnam", side_effect=KeyError("ttp-watchdog")),
        patch("ttp.watchdog.service.WATCHDOG_SERVICE_PATH") as path,
    ):
        service._write_watchdog_service_unit()

    unit = path.write_text.call_args.args[0]
    assert "User=ttp-watchdog" not in unit
    assert "AmbientCapabilities" not in unit
    # The start limiter is unconditional: a broken unit must latch to `failed`.
    assert "StartLimitBurst=5" in unit


# ---------------------------------------------------------------------------
# An un-redirected reject that fired is an alarm about TTP, not about the user.
#
# `nat output` rewrites a non-bypassed process's destination to 127.0.0.1 before
# filter_out runs, and a bypassed process is accepted above these rules. The only
# way either fires is that the redirect the whole design rests on did not happen.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("counter", "expected"),
    [
        pytest.param("tcp_unredirected_rejected", "TCP", id="unredirected-tcp"),
        pytest.param("dns_unredirected_rejected", "DNS", id="unredirected-dns"),
    ],
)
def test_a_fired_leak_reject_is_an_integrity_failure(counter: str, expected: str) -> None:
    from ttp.watchdog import integrity

    with (
        patch("ttp.watchdog.integrity.dns._is_mount_point", return_value=True),
        patch.object(Path, "read_text", return_value="nameserver 127.0.0.1\n"),
        patch("ttp.watchdog.integrity.state.read_lock", return_value=SESSION),
        patch("ttp.watchdog.integrity.subprocess.run") as run,
        patch("ttp.watchdog.integrity.firewall.read_counters", return_value={counter: 3}),
    ):
        run.return_value = MagicMock(returncode=0, stdout="chain filter_out {}")
        component, message = integrity.check_system_integrity()

    assert component == "firewall"
    assert expected in message
    assert "3 packet(s)" in message


def _check_with_counters(counters: dict[str, int]) -> tuple[str | None, str | None]:
    """One integrity check whose only possible failure is the counter reading."""
    from ttp.watchdog import integrity

    with (
        patch("ttp.watchdog.integrity.dns._is_mount_point", return_value=True),
        patch.object(Path, "read_text", return_value="nameserver 127.0.0.1\n"),
        patch("ttp.watchdog.integrity.state.read_lock", return_value=SESSION),
        patch("ttp.watchdog.integrity.subprocess.run") as run,
        patch("ttp.watchdog.integrity.firewall.read_counters", return_value=counters),
        patch("ttp.watchdog.integrity.tor_control.get_controller", return_value=None),
    ):
        run.return_value = MagicMock(returncode=0, stdout="chain filter_out {}\nactive", stderr="")
        return integrity.check_system_integrity()


# ---------------------------------------------------------------------------
# The leak-reject counters are cumulative; the alarm is about what is new.
#
# A count that stays non-zero would fail every later check, including the
# re-check after healing, so one pre-empted query would end in the killswitch
# even after whatever caused it had stopped. The alarm therefore fires on
# packets counted since the previous check. A first reading has no previous
# check and is compared against zero, so a watchdog that starts mid-incident
# still alarms.
# ---------------------------------------------------------------------------


def test_a_count_that_has_not_moved_since_the_last_check_is_not_an_alarm() -> None:
    assert _check_with_counters({"dns_unredirected_rejected": 3})[0] == "firewall"
    assert _check_with_counters({"dns_unredirected_rejected": 3})[0] != "firewall"


def test_a_count_that_moved_again_is_an_alarm_about_the_new_packets() -> None:
    _check_with_counters({"dns_unredirected_rejected": 3})
    component, message = _check_with_counters({"dns_unredirected_rejected": 5})
    assert component == "firewall"
    assert "2 packet(s)" in message


@pytest.mark.parametrize(("after_reset", "alarms"), [(2, True), (0, False)], ids=["counted-again", "still-zero"])
def test_a_count_that_went_down_was_reset_and_counts_from_zero(after_reset: int, alarms: bool) -> None:
    """A reloaded table starts its counters at zero; the new value is all new."""
    _check_with_counters({"tcp_unredirected_rejected": 5})
    component, _ = _check_with_counters({"tcp_unredirected_rejected": after_reset})
    assert (component == "firewall") is alarms


def test_an_unreadable_reading_does_not_move_the_baseline() -> None:
    """Otherwise the next successful read would report old packets as new."""
    _check_with_counters({"tcp_unredirected_rejected": 3})
    _check_with_counters({})
    assert _check_with_counters({"tcp_unredirected_rejected": 3})[0] != "firewall"


def test_counters_that_cannot_be_read_are_not_an_integrity_failure() -> None:
    """An empty reading means "could not measure", which is not evidence of a leak.

    Escalating on it would let an unreadable counter fire the killswitch.
    """
    from ttp.watchdog import integrity

    with (
        patch("ttp.watchdog.integrity.dns._is_mount_point", return_value=True),
        patch.object(Path, "read_text", return_value="nameserver 127.0.0.1\n"),
        patch("ttp.watchdog.integrity.state.read_lock", return_value=SESSION),
        patch("ttp.watchdog.integrity.subprocess.run") as run,
        patch("ttp.watchdog.integrity.firewall.read_counters", return_value={}),
        patch("ttp.watchdog.integrity.tor_control.get_controller", return_value=None),
    ):
        run.return_value = MagicMock(returncode=0, stdout="chain filter_out {}", stderr="")
        component, _ = integrity.check_system_integrity()

    assert component != "firewall"


# ---------------------------------------------------------------------------
# #80: a table that differs from the one the session applied is tampering.
#
# The check used to look for the text "chain filter_out". `nft flush table inet
# ttp` keeps the chains and removes every rule, so a flushed table passed it
# while everything left in cleartext - measured in the lifecycle VM for as long
# as it was watched.
# ---------------------------------------------------------------------------


def _check_with_fingerprint(recorded: str | None, current: str | None) -> tuple[str | None, str | None]:
    from ttp.watchdog import integrity

    lock = {"table_fingerprint": recorded} if recorded is not None else {}
    with (
        patch("ttp.watchdog.integrity.dns._is_mount_point", return_value=True),
        patch.object(Path, "read_text", return_value="nameserver 127.0.0.1\n"),
        patch("ttp.watchdog.integrity.state.read_lock", return_value=lock),
        patch("ttp.watchdog.integrity.subprocess.run") as run,
        patch("ttp.watchdog.integrity.firewall.table_fingerprint", return_value=current),
        patch("ttp.watchdog.integrity.firewall.read_counters", return_value={}),
        patch("ttp.watchdog.integrity.tor_control.get_controller", return_value=None),
    ):
        run.return_value = MagicMock(returncode=0, stdout="chain filter_out {}\nactive", stderr="")
        return integrity.check_system_integrity()


def test_a_table_that_differs_from_the_applied_one_is_a_firewall_failure() -> None:
    component, message = _check_with_fingerprint("a" * 64, "b" * 64)
    assert component == "firewall"
    assert "differs" in message


def test_the_table_the_session_applied_passes() -> None:
    assert _check_with_fingerprint("a" * 64, "a" * 64)[0] != "firewall"


def test_a_session_without_a_recorded_table_is_a_firewall_failure() -> None:
    """Passing it would let a start that could not read its table back turn this check off."""
    component, message = _check_with_fingerprint(None, "b" * 64)
    assert component == "firewall"
    assert "records no nftables table" in message


def test_a_table_that_cannot_be_read_is_a_firewall_failure() -> None:
    """A deleted table, or an nft that fails, is not "nothing changed"."""
    component, message = _check_with_fingerprint("a" * 64, None)
    assert component == "firewall"
    assert "missing or unreadable" in message


# 3b. #255: no overlap between a stopping watchdog and the next session's unit
@patch("subprocess.run")
@patch("ttp.state.update_lock_keys")
def test_start_watchdog_refuses_while_the_previous_unit_is_deactivating(mock_update, mock_run, temp_watchdog_path):
    mock_run.return_value = MagicMock(stdout="deactivating\n", returncode=3)

    with pytest.raises(TorError, match="still stopping"):
        wd.start_watchdog()

    assert not temp_watchdog_path.exists()  # the old unit was not rewritten under it
    mock_update.assert_not_called()
    assert mock_run.call_args_list[0].args[0][-2:] == ["is-active", "ttp-watchdog"]


@pytest.mark.parametrize(("unit", "client_timeout"), [("TimeoutStopSec=42\n", 52.0), ("TimeoutStopSec=90\n", 100.0)])
@patch("subprocess.run")
def test_stop_watchdog_waits_longer_than_the_units_stop_timeout(mock_run, temp_watchdog_path, unit, client_timeout):
    temp_watchdog_path.parent.mkdir(parents=True, exist_ok=True)
    temp_watchdog_path.write_text(f"[Service]\n{unit}", encoding="utf-8")

    wd.stop_watchdog()

    stop = mock_run.call_args_list[0]
    assert stop.args[0][-2:] == ["stop", "ttp-watchdog"]
    assert stop.kwargs["timeout"] == client_timeout


@patch("subprocess.run")
def test_stop_watchdog_without_a_unit_file_waits_for_the_default_floor(mock_run, temp_watchdog_path):
    wd.stop_watchdog()
    assert mock_run.call_args_list[0].kwargs["timeout"] == 52.0


def test_the_written_unit_and_the_stop_client_agree(temp_watchdog_path):
    """The client timeout is derived from the very line the unit writer emits."""
    from ttp.settings import Settings
    from ttp.watchdog import service

    service._write_watchdog_service_unit(Settings())
    assert service._unit_stop_timeout() >= service.DEFAULT_STOP_TIMEOUT
    line = next(x for x in temp_watchdog_path.read_text().splitlines() if x.startswith("TimeoutStopSec="))
    assert service._unit_stop_timeout() == max(float(line.split("=")[1]), service.DEFAULT_STOP_TIMEOUT)


@patch("ttp.dns.RESOLV_CONF", new="/etc/resolv.conf")
@patch("ttp.dns._is_mount_point", return_value=True)
@patch("subprocess.run")
@patch("ttp.state.read_lock", return_value=SESSION)
def test_a_tor_too_busy_to_answer_is_a_failure_of_tor(_lock, mock_run, _mount):
    """As a timeout of the whole check it cut the host off at once, without a restart of Tor."""
    import time

    mock_run.return_value = MagicMock(stdout="table inet ttp {\n  chain filter_out {}\n}\n", returncode=0)
    with (
        patch("ttp.tor_control.get_controller", side_effect=lambda: time.sleep(5)),
        patch("ttp.watchdog.integrity.TOR_ANSWER_TIMEOUT", 0.05),
    ):
        component, why = wd.check_system_integrity()
    assert component == "tor"
    assert "did not answer" in why


def test_a_check_inside_another_keeps_the_outer_deadline():
    import signal
    import time

    from ttp.watchdog.progress import CheckDeadline, bounded_check

    def outer():
        with pytest.raises(CheckDeadline):
            bounded_check(lambda: time.sleep(5), 0.05)
        time.sleep(5)

    began = time.monotonic()
    with pytest.raises(CheckDeadline):
        bounded_check(outer, 0.3)
    assert 0.25 < time.monotonic() - began < 2
    with pytest.raises(CheckDeadline):
        bounded_check(lambda: bounded_check(lambda: time.sleep(5), 60), 0.1)
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
