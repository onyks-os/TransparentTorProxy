# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Tests for ttp.cli - CLI entry point.

All external calls (firewall, DNS, Tor, network) are fully mocked.
Tests verify command orchestration logic, not system interactions.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
import typer
from typer.testing import CliRunner

from ttp.cli import app
from ttp.commands import lifecycle
from ttp.evidence import ExitCode

runner = CliRunner()


@pytest.mark.parametrize("restore", [False, True])
@pytest.mark.parametrize("failure", [False, True])
def test_vpn_teardown_keeps_recovery_when_guard_cannot_be_released(monkeypatch, restore, failure):
    from ttp.vpn import VPNError

    monkeypatch.setattr("ttp.state.read_lock", lambda **kw: {"vpn": {"required": True}, "tor_uid": 100})
    with (
        patch("ttp.watchdog.stop_watchdog"),
        patch("ttp.tor_control.graceful_shutdown"),
        patch("ttp.tor_install.stop_tor_service"),
        patch("ttp.firewall.apply_teardown_lockdown"),
        patch("ttp.firewall.apply_active_socket_slaughter"),
        patch("ttp.firewall.destroy_rules"),
        patch("ttp.dns.restore_dns"),
        patch("ttp.state.delete_lock"),
        patch("ttp.commands.lifecycle.resolve_optional", return_value=None),
        patch("ttp.commands.lifecycle.time.sleep"),
        patch(
            "ttp.vpn_guard.release_after_stop", side_effect=VPNError("Guard retained") if failure else None
        ) as release,
    ):
        result = runner.invoke(app, ["stop", *(["--restore-only"] if restore else [])])
    assert result.exit_code == (8 if failure else 0), result.output
    release.assert_called_once()
    assert ("terminated" in result.output or "Network restored" in result.output) is (not failure)


def test_partial_vpn_start_requires_explicit_restore(tmp_path, monkeypatch):
    intent = tmp_path / "intent"
    intent.write_text("{}")
    monkeypatch.setattr("ttp.vpn_guard.INTENT", intent)
    monkeypatch.setattr("ttp.state.read_lock", lambda **kw: None)
    result = runner.invoke(app, ["stop"])
    assert result.exit_code == 10 and "restore-only" in result.output
    assert lifecycle.finish_interrupted_start() == 10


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


def _mock_cmd_tokens(cmd: object) -> list[str]:
    """Split mocked subprocess.run argv into tokens (avoids substring `in` on raw cmd)."""
    if isinstance(cmd, str):
        return cmd.split()
    if isinstance(cmd, (list, tuple)):
        return [str(arg) for arg in cmd]
    return str(cmd).split()


@pytest.fixture(autouse=True)
def _mock_logging():
    with patch("ttp.cli._setup_logging"):
        yield


@pytest.fixture(autouse=True)
def _mock_tmpfs_preflight():
    """start() calls check_tmpfs_space(); mock so CLI tests stay hermetic."""
    with patch("ttp.state.check_tmpfs_space"):
        yield


@pytest.fixture(autouse=True)
def _mock_tor_port_block():
    """The port block is an nft call of its own; tests that count nft calls ignore it."""
    with patch("ttp.firewall.block_tor_ports"):
        yield


@pytest.fixture(autouse=True)
def _mock_root_euid():
    """Most CLI commands require root; mock geteuid to 0 by default."""
    with patch("os.geteuid", return_value=0):
        yield


# start


@patch("ttp.watchdog.stop_watchdog")
@patch("ttp.state.delete_lock")
@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.tor_control.graceful_shutdown", return_value=True)
@patch(
    "ttp.state.read_lock",
    return_value={"dns_backup": {"mount_target": "/etc/resolv.conf"}},
)
def test_stop_active_session(
    mock_read,
    mock_graceful,
    mock_stop_tor,
    mock_fw,
    mock_dns,
    mock_del,
    mock_stop_wd,
):
    """stop with active session -> graceful shutdown, then stops tor, restores network."""
    result = runner.invoke(app, ["stop"])
    assert result.exit_code == 0
    assert "terminated" in result.output
    assert mock_graceful.call_count == 1
    assert mock_graceful.call_args.kwargs == {"timeout": 10}
    assert mock_stop_tor.call_count == 1
    assert mock_fw.call_count == 1
    assert mock_dns.call_count == 1
    assert mock_del.call_count == 1
    assert mock_stop_wd.call_count == 1


@patch("ttp.watchdog.stop_watchdog")
@patch("ttp.state.delete_lock")
@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.tor_control.graceful_shutdown", return_value=False)
@patch(
    "ttp.state.read_lock",
    return_value={"dns_backup": {"mount_target": "/etc/resolv.conf"}},
)
def test_stop_graceful_shutdown_failure_continues(
    mock_read,
    mock_graceful,
    mock_stop_tor,
    mock_fw,
    mock_dns,
    mock_del,
    mock_stop_wd,
):
    """stop continues even if graceful_shutdown fails."""
    result = runner.invoke(app, ["stop"])
    assert result.exit_code == 0
    assert "terminated" in result.output
    assert mock_graceful.call_count == 1
    assert mock_stop_tor.call_count == 1
    assert mock_fw.call_count == 1
    assert mock_stop_wd.call_count == 1


@patch("ttp.state.read_lock", return_value=None)
def test_stop_no_session(mock_read):
    """stop with no session -> clean exit."""
    result = runner.invoke(app, ["stop"])
    assert result.exit_code == 0
    assert "No active session" in result.output
    assert mock_read.call_count == 1


# status


@patch("ttp.watchdog.stop_watchdog")
@patch("ttp.state.delete_lock")
@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("ttp.tor_install.stop_tor_service")
@patch(
    "ttp.state.read_lock",
    return_value={"dns_backup": {"mount_target": "/etc/resolv.conf"}},
)
def test_stop_restore_only_with_lock(
    mock_read,
    mock_stop_tor,
    mock_fw,
    mock_dns,
    mock_del,
    mock_stop_wd,
):
    result = runner.invoke(app, ["stop", "--restore-only"])
    assert result.exit_code == 0
    assert "Forcing network restoration" in result.output
    assert "Network restored" in result.output
    assert mock_stop_tor.call_count == 1
    assert mock_fw.call_count == 1
    assert mock_dns.call_args[0][0] == {"mount_target": "/etc/resolv.conf"}
    assert mock_del.call_count == 1
    assert mock_stop_wd.call_count == 1


@patch("ttp.watchdog.stop_watchdog")
@patch("ttp.state.delete_lock")
@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.state.read_lock", return_value=None)
def test_stop_restore_only_no_lock(
    mock_read,
    mock_stop_tor,
    mock_fw,
    mock_dns,
    mock_del,
    mock_stop_wd,
):
    result = runner.invoke(app, ["stop", "--restore-only"])
    assert result.exit_code == 0
    assert "Forcing network restoration" in result.output
    assert "Network restored" in result.output
    assert mock_stop_tor.call_count == 1
    assert mock_fw.call_count == 1
    assert mock_dns.call_args[0][0] is None
    assert mock_del.call_count == 1
    assert mock_stop_wd.call_count == 1


# restart


@patch("ttp.commands.stop_restart.start_command")
@patch("time.sleep")
@patch("ttp.commands.stop_restart._do_stop")
@patch("ttp.state.read_lock", return_value={"pid": 1234})
def test_restart_active_session(mock_read, mock_stop, mock_sleep, mock_start):
    result = runner.invoke(app, ["restart", "--interface", "wlan0", "--bootstrap-timeout", "300"])
    assert result.exit_code == 0
    assert "Stopping current session" in result.output
    assert mock_stop.call_count == 1
    assert mock_sleep.call_args[0][0] == 1
    kwargs = mock_start.call_args.kwargs
    assert kwargs["interface"] == "wlan0"
    assert kwargs["bootstrap_timeout"] == 300
    assert kwargs["transport_port"] == 9041
    assert kwargs["dns_port"] == 9054
    assert kwargs["allow_root"] is False
    assert kwargs["external_daemon"] is False
    assert kwargs["ipv6"] is None


@patch("ttp.commands.stop_restart.start_command", side_effect=typer.Exit(code=ExitCode.UNVERIFIED))
@patch("time.sleep")
@patch("ttp.commands.stop_restart._do_stop")
@patch("ttp.state.read_lock", return_value={"pid": 1234})
def test_restart_propagates_the_unverified_exit_code(mock_read, mock_stop, mock_sleep, mock_start):
    """
    restart must not swallow the distinction start draws.

    restart tears the session down and then calls start, so it inherits both of
    start's failure windows: a Tor unit that will not start leaves the host on
    clearnet (exit 1), and a Tor that never bootstraps leaves it blocked but
    fail-closed (exit 3). Those demand opposite responses from a caller, so the
    code has to survive the wrapper rather than collapsing into 0 or 1.
    """
    result = runner.invoke(app, ["restart"])
    assert result.exit_code == ExitCode.UNVERIFIED
    assert mock_stop.call_count == 1


@patch("ttp.commands.stop_restart.start_command")
@patch("ttp.commands.stop_restart._do_stop")
@patch("ttp.state.read_lock", return_value=None)
def test_restart_inactive_session(mock_read, mock_stop, mock_start):
    result = runner.invoke(app, ["restart"])
    assert result.exit_code == 0
    assert "No active session found, starting a new one" in result.output
    assert mock_stop.call_count == 0
    kwargs = mock_start.call_args.kwargs
    assert kwargs["interface"] is None
    assert kwargs["bootstrap_timeout"] == 180
    assert kwargs["transport_port"] == 9041
    assert kwargs["dns_port"] == 9054
    assert kwargs["allow_root"] is False
    assert kwargs["external_daemon"] is False
    assert kwargs["ipv6"] is None


# check


@patch("ttp.commands.stop_restart.start_command")
@patch("time.sleep")
@patch("ttp.commands.stop_restart._do_stop")
@patch("ttp.state.read_lock", return_value={"pid": 1234})
def test_restart_custom_ports(mock_read, mock_stop, mock_sleep, mock_start):
    """restart propagates custom ports to start command."""
    result = runner.invoke(app, ["restart", "-t", "9080", "-d", "9090"])
    assert result.exit_code == 0
    assert "Stopping current session" in result.output
    assert mock_stop.call_count == 1
    kwargs = mock_start.call_args.kwargs
    assert kwargs["transport_port"] == 9080
    assert kwargs["dns_port"] == 9090
    assert kwargs["bootstrap_timeout"] == 180


@patch("ttp.state.read_lock")
@patch("ttp.state.delete_lock")
@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.tor_control.graceful_shutdown")
def test_stop_external_daemon(
    mock_shutdown,
    mock_stop_svc,
    mock_destroy,
    mock_restore,
    mock_delete_lock,
    mock_read_lock,
):
    """Verify stop command on BYOD session removes firewall/DNS but does not stop Tor daemon."""
    mock_read_lock.return_value = {
        "pid": 1234,
        "dns_backup": {"interface": "eth0"},
        "external_daemon": True,
    }

    result = runner.invoke(app, ["stop"])
    assert result.exit_code == 0
    assert "Session terminated" in result.output

    assert mock_shutdown.call_count == 0
    assert mock_stop_svc.call_count == 0
    assert mock_destroy.call_count == 1
    assert mock_restore.call_args[0][0] == {"interface": "eth0"}
    assert mock_delete_lock.call_count == 1


@patch("ttp.state.delete_lock")
@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("subprocess.run")
@patch("ttp.commands.lifecycle.resolve_optional", return_value="/usr/sbin/conntrack")
@patch("time.sleep")
@patch("ttp.firewall.apply_active_socket_slaughter")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.tor_control.graceful_shutdown")
@patch("ttp.firewall.apply_teardown_lockdown")
@patch("pwd.getpwnam")
@patch(
    "ttp.state.read_lock",
    return_value={"dns_backup": {}, "tor_uid": 123, "transport_port": 9041},
)
@patch("ttp.watchdog.stop_watchdog")
def test_stop_graceful_teardown_sequence(
    mock_stop_wd,
    mock_read,
    mock_getpwnam,
    mock_lockdown,
    mock_graceful,
    mock_stop_tor,
    mock_slaughter,
    mock_sleep,
    mock_which,
    mock_run,
    mock_destroy,
    mock_restore,
    mock_delete,
):
    """Verify stop executes the full lockdown, Tor graceful teardown, socket slaughter, delay, conntrack flush, and cleanup sequence in order."""
    call_order = []
    mock_stop_wd.side_effect = lambda *args, **kwargs: call_order.append("stop_wd")
    mock_lockdown.side_effect = lambda *args, **kwargs: call_order.append("lockdown")
    mock_graceful.side_effect = lambda *args, **kwargs: call_order.append("graceful")
    mock_stop_tor.side_effect = lambda *args, **kwargs: call_order.append("stop_tor")
    mock_slaughter.side_effect = lambda *args, **kwargs: call_order.append("slaughter")
    mock_sleep.side_effect = lambda *args, **kwargs: call_order.append("sleep")
    mock_run.side_effect = lambda *args, **kwargs: call_order.append("run")
    mock_destroy.side_effect = lambda *args, **kwargs: call_order.append("destroy")
    mock_restore.side_effect = lambda *args, **kwargs: call_order.append("restore") or True
    mock_delete.side_effect = lambda *args, **kwargs: call_order.append("delete")

    def close_sockets(port, tor_uid=None):
        assert tor_uid == 123
        assert port == 9041
        call_order.append("close_sockets")
        return 0

    def block(transport_port, dns_port):
        assert (transport_port, dns_port) == (9041, 9054)
        call_order.append("block_ports")

    with (
        patch("ttp.firewall.close_redirected_sockets", side_effect=close_sockets),
        patch("ttp.firewall.block_tor_ports", side_effect=block),
    ):
        result = runner.invoke(app, ["stop"])
    assert result.exit_code == 0

    assert mock_run.call_args[0][0] == ["/usr/sbin/conntrack", "-F"]
    assert mock_run.call_args.kwargs == {"capture_output": True, "text": True, "check": True, "timeout": 10}
    assert mock_lockdown.call_args[0][0] == 123
    assert mock_slaughter.call_count == 1
    assert mock_sleep.call_args[0][0] == 0.3

    expected_order = [
        "stop_wd",
        "lockdown",
        # Tor's ports are unprivileged: the redirect to them is blocked
        # before Tor frees them.
        "block_ports",
        "graceful",
        "stop_tor",
        "slaughter",
        "sleep",
        # Redirected sockets die while the lockdown and redirect still hold,
        # before conntrack loses their mapping and the rules are removed.
        "close_sockets",
        "run",
        "destroy",
        "restore",
        "delete",
    ]
    assert call_order == expected_order


@patch("ttp.state.delete_lock")
@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("subprocess.run")
@patch("ttp.commands.lifecycle.resolve_optional", return_value=None)
@patch("time.sleep")
@patch("ttp.firewall.apply_active_socket_slaughter")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.tor_control.graceful_shutdown")
@patch("ttp.firewall.apply_teardown_lockdown")
@patch("pwd.getpwnam")
@patch(
    "ttp.state.read_lock",
    return_value={"dns_backup": {}, "tor_uid": 123, "transport_port": 9041},
)
@patch("ttp.watchdog.stop_watchdog")
def test_stop_graceful_teardown_no_conntrack(
    mock_stop_wd,
    mock_read,
    mock_getpwnam,
    mock_lockdown,
    mock_graceful,
    mock_stop_tor,
    mock_slaughter,
    mock_sleep,
    mock_which,
    mock_run,
    mock_destroy,
    mock_restore,
    mock_delete,
):
    """Verify stop skips conntrack flushing if conntrack binary is not found in PATH."""
    result = runner.invoke(app, ["stop"])
    assert result.exit_code == 0
    assert mock_which.call_args[0][0] == "conntrack"
    assert mock_run.call_count == 0


# bypass


def test_do_stop_clears_the_lock_even_when_dns_restore_fails():
    """Once the table is destroyed the lock must not survive.

    do_stop had no try/finally: an exception from restore_dns left the
    firewall gone, the overlay mounted and the lock in place, which then made
    `ttp status` report a live session, `ttp stop` repeat the failure and the
    next `ttp start` refuse with a concurrency error -- all while the host was
    routing in cleartext.
    """
    with (
        patch("ttp.state.read_lock", return_value={"pid": 1, "tor_uid": 107}),
        patch("ttp.commands.lifecycle.firewall"),
        patch("ttp.commands.lifecycle.tor_install"),
        patch("ttp.commands.lifecycle.dns.restore_dns", side_effect=RuntimeError("umount timed out")),
        patch("ttp.commands.lifecycle.resolve_optional", return_value=None),
        patch("ttp.state.delete_lock") as delete_lock,
        pytest.raises(typer.Exit) as exc,
    ):
        lifecycle.do_stop()

    delete_lock.assert_called_once()
    # The session is over, but DNS may still point at Tor: not a success.
    assert exc.value.exit_code == 1


def test_do_stop_keeps_the_lock_when_the_table_cannot_be_removed():
    """The table may still hold the host: `status` and `stop` must still see the session."""
    from ttp.exceptions import FirewallError

    with (
        patch("ttp.state.read_lock", return_value={"pid": 1, "tor_uid": 107}),
        patch("ttp.commands.lifecycle.firewall.destroy_rules", side_effect=FirewallError("nft: busy")),
        patch("ttp.commands.lifecycle.firewall.apply_teardown_lockdown"),
        patch("ttp.commands.lifecycle.firewall.apply_active_socket_slaughter"),
        patch("ttp.commands.lifecycle.close_redirected_or_retain"),
        patch("ttp.commands.lifecycle.tor_install"),
        patch("ttp.tor_control.graceful_shutdown"),
        patch("ttp.commands.lifecycle.time.sleep"),
        patch("ttp.commands.lifecycle.dns.restore_dns") as restore_dns,
        patch("ttp.commands.lifecycle.resolve_optional", return_value=None),
        patch("ttp.state.delete_lock") as delete_lock,
        pytest.raises(typer.Exit) as exc,
    ):
        lifecycle.do_stop()

    assert exc.value.exit_code == 8
    delete_lock.assert_not_called()
    restore_dns.assert_not_called()


def test_a_conntrack_flush_that_times_out_does_not_abort_the_teardown():
    import subprocess

    with (
        patch("ttp.state.read_lock", return_value={"pid": 1, "tor_uid": 107}),
        patch("ttp.commands.lifecycle.firewall") as firewall,
        patch("ttp.commands.lifecycle.close_redirected_or_retain"),
        patch("ttp.commands.lifecycle.tor_install"),
        patch("ttp.tor_control.graceful_shutdown"),
        patch("ttp.commands.lifecycle.time.sleep"),
        patch("ttp.commands.lifecycle.dns.restore_dns", return_value=True),
        patch("ttp.commands.lifecycle.resolve_optional", return_value="/usr/sbin/conntrack"),
        patch("ttp.commands.lifecycle.subprocess.run", side_effect=subprocess.TimeoutExpired("conntrack", 10)),
        patch("ttp.state.delete_lock") as delete_lock,
    ):
        lifecycle.do_stop()

    firewall.destroy_rules.assert_called_once()
    delete_lock.assert_called_once()


def test_do_stop_is_a_no_op_without_a_lock():
    """No session, nothing to tear down -- and nothing to report as torn down."""
    with (
        patch("ttp.state.read_lock", return_value=None),
        patch("ttp.commands.lifecycle.firewall") as firewall,
        patch("ttp.state.delete_lock") as delete_lock,
    ):
        lifecycle.do_stop()

    firewall.destroy_rules.assert_not_called()
    delete_lock.assert_not_called()


def test_do_stop_ignores_a_non_integer_tor_uid_from_the_lock():
    """A lock value that is not a uid falls through to the real lookups.

    It must never be formatted into the nft rule: nft lexes its joined argv
    line-wise, so a newline there becomes another root command.
    """
    with (
        patch(
            "ttp.state.read_lock",
            return_value={"pid": 1, "tor_uid": "0\ninsert rule inet ttp filter_out accept #"},
        ),
        patch("ttp.commands.lifecycle.firewall") as firewall,
        patch("ttp.commands.lifecycle.tor_install"),
        patch("ttp.commands.lifecycle.dns"),
        patch("ttp.commands.lifecycle.get_uid_from_port", return_value=107),
        patch("ttp.commands.lifecycle.resolve_optional", return_value=None),
        patch("ttp.state.delete_lock"),
    ):
        lifecycle.do_stop()

    firewall.apply_teardown_lockdown.assert_called_once_with(107)


def test_do_stop_survives_a_watchdog_that_will_not_stop():
    """A stuck watchdog must not prevent the firewall from being torn down."""
    with (
        patch("ttp.state.read_lock", return_value={"pid": 1, "watchdog_active": True, "tor_uid": 107}),
        patch("ttp.watchdog.stop_watchdog", side_effect=RuntimeError("systemctl hung")),
        patch("ttp.commands.lifecycle.firewall") as firewall,
        patch("ttp.commands.lifecycle.tor_install"),
        patch("ttp.commands.lifecycle.dns"),
        patch("ttp.commands.lifecycle.resolve_optional", return_value=None),
        patch("ttp.state.delete_lock") as delete_lock,
    ):
        lifecycle.do_stop()

    firewall.destroy_rules.assert_called_once()
    delete_lock.assert_called_once()


def test_the_signal_handler_only_raises():
    """It runs between two bytecodes of start, maybe while an nft child still runs.

    Tearing down there could destroy the table before that child loads it, so
    the handler changes nothing: interruptible_start undoes the start once the
    in-flight call has unwound.
    """
    with (
        patch("ttp.commands.lifecycle.do_stop") as do_stop,
        patch("ttp.commands.lifecycle.restore_without_session") as restore,
        pytest.raises(lifecycle.StartInterrupted) as interrupted,
    ):
        lifecycle.signal_handler(15, None)

    assert interrupted.value.signum == 15
    do_stop.assert_not_called()
    restore.assert_not_called()


def test_an_interrupted_recorded_start_stops_the_session_and_exits_one(monkeypatch):
    """The network is restored, and start does not report a session it never finished."""
    monkeypatch.setattr("ttp.state.read_lock", lambda **kw: {"session_id": "s", "pid": 1})
    monkeypatch.setattr("ttp.session_safety.emergency_latched", lambda lock: False)
    with patch("ttp.commands.lifecycle.do_stop") as do_stop:
        assert lifecycle.finish_interrupted_start() == 1
    do_stop.assert_called_once()


@pytest.mark.parametrize("restore", [False, True])
def test_surviving_redirected_sockets_keep_the_rules_and_the_session(monkeypatch, restore):
    """A redirected socket that cannot be closed would leave in cleartext once the rules go."""
    from ttp.firewall.redirected import RedirectedSocketsRemain

    monkeypatch.setattr("ttp.state.read_lock", lambda **kw: {"tor_uid": 100, "transport_port": 9141})
    with (
        patch("ttp.watchdog.stop_watchdog"),
        patch("ttp.tor_control.graceful_shutdown"),
        patch("ttp.tor_install.stop_tor_service"),
        patch("ttp.firewall.apply_teardown_lockdown"),
        patch("ttp.firewall.apply_active_socket_slaughter"),
        patch(
            "ttp.firewall.close_redirected_sockets",
            side_effect=RedirectedSocketsRemain("1 redirected TCP connection(s) could not be closed"),
        ) as close,
        patch("ttp.firewall.destroy_rules") as destroy,
        patch("ttp.dns.restore_dns") as restore_dns,
        patch("ttp.state.delete_lock") as delete,
        patch("ttp.commands.lifecycle.resolve_optional", return_value="/usr/sbin/conntrack"),
        patch("ttp.commands.lifecycle.subprocess.run") as flush,
        patch("ttp.commands.lifecycle.time.sleep"),
    ):
        result = runner.invoke(app, ["stop", *(["--restore-only"] if restore else [])])
    assert result.exit_code == 8, result.output
    close.assert_called_once_with(9141, tor_uid=100)
    assert "could not be closed" in result.output
    destroy.assert_not_called()
    restore_dns.assert_not_called()
    delete.assert_not_called()
    flush.assert_not_called()


def test_restore_only_blocks_tor_ports_before_tor_stops():
    """Tor's ports are unprivileged: the redirect is blocked before they are free."""
    order: list[str] = []
    lock = {"transport_port": 9141, "dns_port": 9154, "tor_uid": 123}
    with (
        patch("ttp.watchdog.stop_watchdog"),
        patch("ttp.state.read_lock", return_value=lock),
        patch("ttp.state.delete_lock"),
        patch("ttp.dns.restore_dns"),
        patch("ttp.firewall.destroy_rules"),
        patch("ttp.firewall.close_redirected_sockets", return_value=0),
        patch("ttp.firewall.apply_teardown_lockdown", side_effect=lambda uid: order.append(f"lockdown {uid}")),
        patch("ttp.firewall.block_tor_ports", side_effect=lambda t, d: order.append(f"block {t} {d}")),
        patch("ttp.tor_control.graceful_shutdown", side_effect=lambda **kw: order.append("graceful")),
        patch("ttp.tor_install.stop_tor_service", side_effect=lambda: order.append("stop_tor")),
    ):
        result = runner.invoke(app, ["stop", "--restore-only"])
    assert result.exit_code == 0, result.output
    assert order[:4] == ["lockdown 123", "block 9141 9154", "graceful", "stop_tor"]


@pytest.mark.parametrize("code", [9, 1], ids=["notification-failed", "dns-not-restored"])
@patch("ttp.commands.stop_restart.start_command")
@patch("time.sleep")
def test_restart_goes_on_when_the_old_session_is_gone(_sleep, mock_start, code):
    """Ending there left the host in cleartext because a desktop notification had failed."""
    lock = {"pid": 1234}

    def stop():
        nonlocal lock
        lock = None
        raise typer.Exit(code=code)

    with patch("ttp.state.read_lock", side_effect=lambda **_: lock), patch("ttp.commands.stop_restart._do_stop", stop):
        result = runner.invoke(app, ["restart"])
    assert mock_start.call_count == 1
    assert result.exit_code == 0


@patch("ttp.commands.stop_restart.start_command")
@patch("ttp.commands.stop_restart._do_stop", side_effect=typer.Exit(code=8))
@patch("ttp.state.read_lock", return_value={"pid": 1234})
def test_restart_ends_when_the_old_session_was_kept(_read, _stop, mock_start):
    result = runner.invoke(app, ["restart"])
    assert result.exit_code == 8
    assert mock_start.call_count == 0
