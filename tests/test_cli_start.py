# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Behavioural tests for `ttp start`.

Mocks sit at the system boundary - `subprocess`, `pwd`, the filesystem, the Tor
control port - and the assertions are on what was *produced*: the generated
nftables ruleset, the lock file contents, the rendered CLI output.

That distinction is the whole point of this file. Its predecessor asserted on
the sequence of internal calls, which is how `ttp restart` shipped broken with a
dedicated passing test: the test encoded what the code did, so when the code was
wrong the test agreed with it.
"""

from __future__ import annotations

import os
import types
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from ttp import state
from ttp.cli import app
from ttp.evidence import ExitCode, Result, Verification, VerificationState
from ttp.exceptions import DNSError, FirewallError, StateError, TorError
from ttp.runtime_records import RecordStore
from ttp.tor_detect import TOR_ACCOUNTS

runner = CliRunner()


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
def _mock_listener_owners():
    """BYOD reads socket owners from /proc; TestVerifyExternalListeners covers it."""
    with patch("ttp.commands.start.verify_external_listeners"):
        yield


@pytest.fixture(autouse=True)
def _mock_tmpfs_preflight():
    """start() calls check_tmpfs_space(); mock so CLI tests stay hermetic."""
    with (
        patch("ttp.state.check_tmpfs_space"),
        patch("ttp.commands.start.require_systemd"),
        patch("ttp.commands.start._is_port_in_use", return_value=False),
    ):
        yield


@pytest.fixture(autouse=True)
def _mock_watchdog_start():
    """The watchdog is on by default (#318); tests that exercise it patch it themselves."""
    with patch("ttp.watchdog.start_watchdog"):
        yield


@pytest.fixture(autouse=True)
def _mock_root_euid():
    """Most CLI commands require root; mock geteuid to 0 by default."""
    with patch("os.geteuid", return_value=0):
        yield


@pytest.fixture
def mock_base_start(tmp_path, monkeypatch):
    """Standard preflight/tor mocks for happy-path ttp start commands."""
    directory = tmp_path / "runtime"
    directory.mkdir()
    store = RecordStore(directory / "watchdog", os.getuid(), os.getgid())
    monkeypatch.setattr(state, "ensure_runtime_dir", lambda: None)
    monkeypatch.setattr("ttp.ux.STAR_NOTIFIED_PATH", directory / ".starred_notified")
    monkeypatch.setattr("ttp.commands.start.session_store", lambda: store)
    monkeypatch.setattr("ttp.session_safety.session_store", lambda: store)
    monkeypatch.setattr("ttp.session_report.session_store", lambda: store)

    def recorded(*args, **kwargs):
        call = getattr(state.write_lock, "call_args", None)
        return {"session_id": "test-session", "phase": "running", **call.kwargs} if call else None

    with (
        patch(
            "ttp.commands.start._verify_tor",
            return_value=Verification(VerificationState.CONFIRMED, "tor.confirmed", "1.2.3.4"),
        ),
        patch("ttp.dns.apply_dns", return_value={"interface": "eth0"}),
        patch("ttp.dns.detect_active_interface", return_value="eth0"),
        patch(
            "ttp.tor_install.ensure_tor_ready",
            return_value={
                "is_installed": True,
                "is_running": True,
                "is_configured": True,
                "tor_user": "debian-tor",
                "version": "0.4.8.10",
            },
        ),
        patch("ttp.tor_install.setup_selinux_if_needed"),
        patch("ttp.state.read_lock", side_effect=recorded),
    ):
        yield


# start


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_removes_the_records_of_earlier_sessions(
    mock_write, mock_getpwnam, mock_run_nft, mock_run_nft_str, mock_base_start, tmp_path
):
    store = RecordStore(tmp_path / "runtime" / "watchdog", os.getuid(), os.getgid())
    store.prepare()
    store.write("watchdog", "an-earlier-session", {})
    with patch("ttp.firewall.table_fingerprint", return_value="x"):
        result = runner.invoke(app, ["start"])
    assert result.exit_code == 0, result.output
    assert store.read("watchdog", "an-earlier-session") is None


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
@pytest.mark.parametrize("confinement", [None, {"required": True, "profile": "ttp-tor"}])
def test_start_happy_path(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_base_start,
    confinement,
):
    """start with all systems go -> session active, ruleset generated, lock written."""
    from ttp import tor_install

    tor_install.ensure_tor_ready.return_value["apparmor"] = confinement
    result = runner.invoke(app, ["start"])
    assert result.exit_code == 0, result.output
    assert "Session active" in result.output

    # Assert produced artifact: generated nftables script
    assert mock_nft_str.call_count == 1
    ruleset = mock_nft_str.call_args[0][0]
    assert "127.0.0.1:9041" in ruleset
    assert "127.0.0.1:9054" in ruleset
    assert "meta skuid 110" in ruleset
    assert "policy drop" in ruleset

    # Assert lock artifact contents
    assert mock_write.call_count == 1
    lock_kwargs = mock_write.call_args.kwargs
    assert lock_kwargs["transport_port"] == 9041
    assert lock_kwargs["dns_port"] == 9054
    assert lock_kwargs["interface"] == "eth0"
    assert lock_kwargs["external_daemon"] is False
    assert lock_kwargs["tor_uid"] == 110
    assert lock_kwargs.get("apparmor") == confinement


@pytest.mark.parametrize("condition", ["ready", "changed", "retained"])
def test_required_vpn_is_frozen_and_guard_precedes_tor(mock_base_start, monkeypatch, condition):
    from ttp.vpn import VPNPolicy

    profile = VPNPolicy(
        "12345678-1234-4234-8234-123456789012",
        "/org/freedesktop/NetworkManager/ActiveConnection/1",
        "wg0",
        7,
        "eth0",
        2,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "192.0.2.1",
        51820,
        51820,
        False,
    )
    events = []

    def ready(**kwargs):
        kwargs["before_start"]("tor")
        events.append("tor-started")
        return {"tor_user": "tor"}

    with (
        patch("ttp.tor_install.ensure_tor_ready", side_effect=ready),
        patch("ttp.commands.start.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=100)),
        patch("ttp.vpn.inspect_profile", side_effect=[profile, None if condition == "changed" else profile]),
        patch("ttp.vpn_guard.retained", return_value=condition == "retained"),
        patch("ttp.vpn_guard.install", side_effect=lambda *a: events.append("guard-verified")),
        patch("ttp.firewall.apply_rules", return_value=100) as rules,
        patch("ttp.state.write_lock") as lock,
        patch("ttp.watchdog.start_watchdog"),
    ):
        result = runner.invoke(
            app, ["start", "--require-vpn", profile.uuid, "--watchdog", "--no-lan-bypass", "--no-ipv6"]
        )
    if condition == "ready":
        assert result.exit_code == 0, result.output
        assert events == ["guard-verified", "tor-started"]
        assert rules.call_args.kwargs["vpn"] == profile.snapshot()
        assert lock.call_args.kwargs["vpn"] == profile.snapshot()
        assert lock.call_args.kwargs["tor_uid"] == 100
    else:
        assert result.exit_code == 10, result.output
        assert events == []
        lock.assert_not_called()
        rules.assert_not_called()


@patch("os.geteuid", return_value=1000)
def test_start_requires_root(mock_euid):
    """start without root -> exit code 1."""
    result = runner.invoke(app, ["start"])
    assert result.exit_code == 1
    assert "root" in result.output


@patch("ttp.firewall.apply_rules")
@patch("ttp.state.read_lock", return_value={"pid": 1234})
def test_start_refuses_a_lock_left_by_an_older_ttp(mock_read, mock_apply):
    """A pre-0.5 lock has no session_id; its table and overlay are `ttp stop`'s to remove."""
    result = runner.invoke(app, ["start"])
    assert result.exit_code == 1
    assert "sudo ttp stop" in result.output
    mock_apply.assert_not_called()


# stop


@patch("ttp.dns.apply_dns", return_value={"interface": "wlan0"})
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_with_interface_flag(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_apply_dns,
    mock_base_start,
):
    """start --interface wlan0 -> uses wlan0 instead of auto-detect."""
    result = runner.invoke(app, ["start", "--interface", "wlan0"])
    assert result.exit_code == 0, result.output
    assert mock_apply_dns.call_args.args == ()
    assert mock_apply_dns.call_args.kwargs["dns_port"] == 9054
    assert mock_write.call_args.kwargs["interface"] == "wlan0"


@patch("ttp.dns.detect_active_interface", return_value=None)
@patch("ttp.dns.apply_dns", return_value={})
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_without_a_default_route_records_no_interface(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_apply_dns,
    mock_detect,
    mock_base_start,
):
    """No default route: the session records no interface instead of a guess (#194)."""
    result = runner.invoke(app, ["start"])
    assert result.exit_code == 0, result.output
    assert mock_write.call_args.kwargs["interface"] is None
    assert "eth0" not in result.output


# health check warning


@patch("ttp.state.delete_lock")
@patch("ttp.firewall.destroy_rules")
@patch(
    "ttp.commands.start._verify_tor",
    return_value=Verification(VerificationState.INCONCLUSIVE, "probe.timeout", "1.2.3.4"),
)
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_tor_verification_fails(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_verify,
    mock_destroy,
    mock_delete_lock,
    mock_base_start,
):
    """
    Tor never bootstraps -> the session is *kept*, and the exit code says so.

    Reaching verification means the ruleset, the DNS overlay and the lock are
    already in place, so the host is fail-closed. Tearing it down here would
    trade a blocked network for an unannounced cleartext one, so the session
    stands; what changes is the signal. This used to exit 0, which let
    `ttp restart && ...` walk onto a blocked network believing it had succeeded.
    """
    result = runner.invoke(app, ["start"])
    assert result.exit_code == ExitCode.UNVERIFIED
    # Rich wraps the panel's text between borders; compare it as one line.
    output = " ".join(result.output.translate(str.maketrans("│╭╮╰╯─", "      ")).split())
    assert "Tor Verification Inconclusive" in output
    assert "does not prove" in output
    assert "held fail-closed" not in output
    # What the session does without Tor, and the evidence for it (ADR 0013).
    assert "read back from the kernel" in output
    assert "blocked, not in clear" in output
    assert mock_verify.call_count == 1

    # The session survives: rules produced, lock written, nothing torn down.
    assert mock_nft_str.call_count == 1
    assert "policy drop" in mock_nft_str.call_args[0][0]
    assert mock_write.call_count == 1
    assert mock_destroy.call_count == 0
    assert mock_delete_lock.call_count == 0


@patch("ttp.watchdog.start_watchdog")
@patch("ttp.commands.start._verify_tor", return_value=Verification(VerificationState.INCONCLUSIVE, "probe.timeout"))
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_unverified_still_starts_the_watchdog(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_verify,
    mock_watchdog,
    mock_base_start,
):
    """The exit is raised *after* the watchdog gets its chance to start.

    An unverified session is the one that most needs watching; raising as soon
    as verification failed would have silently dropped `--watchdog`.
    """
    result = runner.invoke(app, ["start", "--watchdog"])
    assert result.exit_code == ExitCode.UNVERIFIED
    assert mock_watchdog.call_count == 1


@patch("ttp.tor_install.ensure_tor_ready", side_effect=TorError("unit failed to start"))
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.state.write_lock")
def test_start_tor_unit_failure_leaves_the_host_in_cleartext(
    mock_write,
    mock_nft_str,
    mock_ensure,
    mock_base_start,
):
    """
    The other half of the recovery contract, and the reason it needs its own code.

    Tor fails at step 1, before a single rule is written, so the host is on
    plain clearnet rather than blocked - the exact opposite of the state above,
    reached from a failure that looks identical at the terminal. The assertion
    is on which state was produced (no ruleset, no lock), not merely that the
    command failed.
    """
    result = runner.invoke(app, ["start"])
    assert result.exit_code == 1
    assert result.exit_code != ExitCode.UNVERIFIED
    assert mock_nft_str.call_count == 0
    assert mock_write.call_count == 0


# ---------------------------------------------------------------------------
# Rollback: what a failure *between* the steps leaves behind
# ---------------------------------------------------------------------------
#
# `start` applies the ruleset at step 2, the DNS overlay at step 3 and the lock
# at step 4, and each of the four `except` blocks in between unwinds a different
# amount of that. Which one runs decides whether the host ends up on plain
# clearnet, held fail-closed, or - the case worth testing for - carrying a
# partial ruleset with no lock file to tell `ttp stop` how to clean it up.
#
# The four branches are deliberately *not* symmetric, and the asymmetry is the
# thing these tests pin down:
#
#   failure            stop_tor_service   destroy_rules   restore_dns
#   FirewallError      yes (managed)      yes             no
#   DNSError           yes (managed)      yes             no
#   unexpected DNS     yes (managed)      yes             no
#   StateError         yes (managed)      yes             YES
#
# `restore_dns` is absent from the first three because there is nothing to
# restore: step 3 has not run yet on the firewall path, and `dns.apply_dns`
# cleans up after itself on the DNS paths - it rolls back its own
# systemd-resolved drop-in, and the bind mount is the last thing it does, so a
# raise means the mount either never happened or never took. By step 4 the
# overlay *is* live, which is why `StateError` is the one branch that has to
# undo it.
#
# Asserting "was destroy_rules called" is not enough on its own. `stop` reads
# the lock file to know what to tear down, so a branch that leaves rules behind
# without a lock leaves a host that `ttp stop` cannot fix - and every one of
# these branches was uncovered until now (#31).


@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.firewall.apply_rules", side_effect=FirewallError("nft: syntax error"))
@patch("ttp.state.write_lock")
def test_start_rolls_back_a_firewall_failure(
    mock_write,
    mock_apply_rules,
    mock_stop_tor,
    mock_destroy,
    mock_restore_dns,
    mock_base_start,
):
    """Step 2 fails: the managed Tor is stopped, the table is destroyed, DNS is untouched.

    This is the branch that produces the widest range of kernel states, because
    `apply_rules` can fail after some of the ruleset is already loaded. Hence
    `destroy_rules` unconditionally, even though nothing may have been applied:
    destroying a table that is not there is free, and leaving half a table
    behind is a host with no working network and no lock file explaining why.
    """
    result = runner.invoke(app, ["start"])

    assert result.exit_code == 1
    assert result.exit_code != ExitCode.UNVERIFIED
    assert "Firewall Setup Failed" in result.output

    assert mock_stop_tor.call_count == 1
    assert mock_destroy.call_count == 1
    # Step 3 never ran, so there is no overlay to undo.
    assert mock_restore_dns.call_count == 0
    # No lock: nothing is left claiming a session is active.
    assert mock_write.call_count == 0


@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.dns.apply_dns", side_effect=DNSError("mount --bind failed"))
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_rolls_back_a_dns_failure(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_apply_dns,
    mock_stop_tor,
    mock_destroy,
    mock_restore_dns,
    mock_base_start,
):
    """Step 3 fails: the ruleset applied at step 2 must not be left behind.

    A fail-closed ruleset with no lock file is the worst of the three possible
    outcomes - the network is down, `ttp status` reports no session, and
    `ttp stop` returns early because `read_lock()` gives it nothing to undo.
    `destroy_rules` here is what stops that.
    """
    result = runner.invoke(app, ["start"])

    assert result.exit_code == 1
    assert "DNS Setup Failed" in result.output

    # The ruleset *was* applied before the failure, and must be gone after it.
    assert mock_nft_str.call_count == 1
    assert mock_destroy.call_count == 1
    assert mock_stop_tor.call_count == 1
    assert mock_write.call_count == 0

    # `apply_dns` rolls back its own partial state, so the caller must not
    # second-guess it with a backup dict it never received.
    assert mock_restore_dns.call_count == 0


@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.dns.apply_dns", side_effect=RuntimeError("resolv.conf is a directory"))
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_rolls_back_an_unexpected_dns_failure(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_apply_dns,
    mock_stop_tor,
    mock_destroy,
    mock_restore_dns,
    mock_base_start,
):
    """An exception `apply_dns` does not wrap in `DNSError` unwinds identically.

    `apply_dns` converts what it anticipates into `DNSError`, so anything
    arriving here is by definition unforeseen - and an unforeseen failure is
    exactly when a tool must not fall through to `raise` with the ruleset still
    loaded. The separate `except Exception` branch exists for that, and this
    test is what keeps the two in step: the teardown must be the same whether
    the failure was expected or not.
    """
    result = runner.invoke(app, ["start"])

    assert result.exit_code == 1
    assert "DNS Setup Failed" in result.output
    # The generic branch reports a generic cause rather than leaking the
    # exception text, so assert on the branch actually taken.
    assert "unexpected error" in result.output

    assert mock_nft_str.call_count == 1
    assert mock_destroy.call_count == 1
    assert mock_stop_tor.call_count == 1
    assert mock_write.call_count == 0
    assert mock_restore_dns.call_count == 0


@patch("ttp.dns.restore_dns")
@patch("ttp.firewall.destroy_rules")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.state.write_lock", side_effect=StateError("/run/ttp is read-only"))
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
def test_start_rolls_back_a_lock_failure_including_dns(
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_write,
    mock_stop_tor,
    mock_destroy,
    mock_restore_dns,
    mock_base_start,
):
    """Step 4 fails: the only branch that also has to undo the DNS overlay.

    By this point `apply_dns` has succeeded, so `/etc/resolv.conf` is a bind
    mount pointing every lookup at Tor's DNSPort. Skipping the restore would
    leave the host resolving nothing at all through a Tor that is about to be
    stopped, with no lock file to say so.

    The backup dict matters as much as the call: `restore_dns` starts with
    `if not backup: return`, so being handed `None` would be a silent no-op
    that still passes a bare `assert called`.
    """
    result = runner.invoke(app, ["start"])

    assert result.exit_code == 1
    assert "Session Tracking Failed" in result.output

    assert mock_stop_tor.call_count == 1
    assert mock_destroy.call_count == 1
    assert mock_restore_dns.call_count == 1
    # The real backup from `apply_dns`, not None - see the docstring.
    assert mock_restore_dns.call_args[0][0] == {"interface": "eth0"}


@patch("ttp.commands.start._is_port_listening_tcp", return_value=True)
@patch("ttp.commands.start._is_port_listening_udp", return_value=True)
@patch("pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=101))
@patch("ttp.firewall.destroy_rules")
@patch("ttp.tor_install.stop_tor_service")
@patch("ttp.firewall.apply_rules", side_effect=FirewallError("nft: syntax error"))
@patch("ttp.state.write_lock")
def test_start_rollback_never_stops_a_tor_it_does_not_own(
    mock_write,
    mock_apply_rules,
    mock_stop_tor,
    mock_destroy,
    mock_pwnam,
    mock_udp,
    mock_tcp,
    mock_base_start,
):
    """In BYOD mode the rollback must not stop the operator's own Tor daemon.

    Every rollback branch guards its `stop_tor_service()` with
    `if not external_daemon`, and that guard is the whole meaning of
    `--external-daemon`: TTP is borrowing a daemon it did not start, which may
    be carrying onion services or another user's circuits. Killing it because
    *TTP's* firewall step failed would be collateral damage from an error that
    has nothing to do with Tor.

    The ruleset still gets destroyed - that part is TTP's own mess to clean up.
    """
    result = runner.invoke(app, ["start", "--external-daemon", "--tor-uid", "debian-tor"])

    assert result.exit_code == 1
    assert mock_stop_tor.call_count == 0
    assert mock_destroy.call_count == 1
    assert mock_write.call_count == 0


# ---------------------------------------------------------------------------
# Failures that are *survived* rather than rolled back
# ---------------------------------------------------------------------------


@patch("ttp.firewall.apply_rules", return_value=4242)
@patch("ttp.state.write_lock")
def test_start_records_the_uid_the_firewall_exempted(mock_write, mock_apply_rules, mock_base_start):
    """The lock's tor_uid is the one the table exempts, resolved once by apply_rules."""
    result = runner.invoke(app, ["start"])

    assert result.exit_code == 0, result.output
    assert mock_write.call_args.kwargs["tor_uid"] == 4242


@patch("ttp.watchdog.start_watchdog", side_effect=RuntimeError("fork failed"))
@patch("ttp.firewall.destroy_rules")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_survives_a_watchdog_that_cannot_start(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_destroy,
    mock_watchdog,
    mock_base_start,
):
    """A required missing watchdog fails loudly, attempts isolation and keeps the session."""
    result = runner.invoke(app, ["start", "--watchdog"])

    assert result.exit_code == 8, result.output
    assert "Required Watchdog Unavailable" in result.output
    assert "CONTAINMENT UNCONFIRMED" in result.output
    assert mock_watchdog.call_count == 1

    # The session itself is untouched.
    assert mock_write.call_count == 1
    assert mock_destroy.call_count == 0


# uninstall


@patch(
    "ttp.commands.start._verify_tor", return_value=Verification(VerificationState.CONFIRMED, "tor.confirmed", "1.2.3.4")
)
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_with_bootstrap_timeout(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_verify,
    mock_base_start,
):
    result = runner.invoke(app, ["start", "--bootstrap-timeout", "300"])
    assert result.exit_code == 0, result.output
    assert mock_verify.call_args.kwargs["timeout"] == 300


# stop --restore-only


@patch("ttp.state.check_tmpfs_space")
@patch("ttp.state.read_lock", return_value=None)
def test_start_tmpfs_check_fails(mock_read, mock_check):
    """start aborts cleanly when /run has no space, without touching system state."""
    from ttp.exceptions import StateError

    mock_check.side_effect = StateError("Insufficient space on /run")

    result = runner.invoke(app, ["start"])
    assert result.exit_code == 1
    assert "Pre-flight Failed" in result.output
    assert "Insufficient space" in result.output
    assert mock_check.call_count == 1


# Custom Ports and Validation Tests


@patch("ttp.commands.start._is_port_in_use", return_value=False)
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_custom_ports_success(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_in_use,
    mock_base_start,
):
    """start with custom valid ports -> propagates them down into ruleset and lock."""
    result = runner.invoke(app, ["start", "--transport-port", "9080", "--dns-port", "9090"])
    assert result.exit_code == 0, result.output
    assert "Session active" in result.output

    # Assert ruleset artifact contains custom ports
    ruleset = mock_nft_str.call_args[0][0]
    assert "127.0.0.1:9080" in ruleset
    assert "127.0.0.1:9090" in ruleset
    assert "127.0.0.1:9041" not in ruleset

    # Assert lock artifact contains custom ports
    assert mock_write.call_args.kwargs["transport_port"] == 9080
    assert mock_write.call_args.kwargs["dns_port"] == 9090


def test_start_invalid_transport_port():
    """start with privileged or invalid transport port -> validation error."""
    # Under 1024
    result = runner.invoke(app, ["start", "-t", "80"])
    assert result.exit_code == 1
    assert "Invalid Port" in result.output
    assert "between 1024 and 65535" in result.output

    # Over 65535
    result = runner.invoke(app, ["start", "-t", "70000"])
    assert result.exit_code == 1
    assert "Invalid Port" in result.output
    assert "between 1024 and 65535" in result.output


def test_start_invalid_dns_port():
    """start with privileged or invalid dns port -> validation error."""
    # Under 1024
    result = runner.invoke(app, ["start", "-d", "53"])
    assert result.exit_code == 1
    assert "Invalid Port" in result.output
    assert "between 1024 and 65535" in result.output

    # Over 65535
    result = runner.invoke(app, ["start", "-d", "65536"])
    assert result.exit_code == 1
    assert "Invalid Port" in result.output
    assert "between 1024 and 65535" in result.output


def test_start_duplicate_ports():
    """start with same port for transport and dns -> validation error."""
    result = runner.invoke(app, ["start", "-t", "9000", "-d", "9000"])
    assert result.exit_code == 1
    assert "Port Conflict" in result.output
    assert "cannot be the same" in result.output


@patch("ttp.commands.start._is_port_in_use", return_value=True)
def test_start_port_already_in_use(mock_in_use):
    """start with port already in use -> pre-flight check error."""
    result = runner.invoke(app, ["start", "-t", "9041"])
    assert result.exit_code == 1
    assert "Port In Use" in result.output
    assert "already in use by another process" in result.output
    assert mock_in_use.call_count == 1


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_with_allow_root_and_no_lan_bypass(
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_base_start,
):
    """start with --allow-root and --no-lan-bypass flags -> ruleset contains root bypass & no LAN bypass."""
    result = runner.invoke(app, ["start", "--allow-root", "--no-lan-bypass"])
    assert result.exit_code == 0, result.output
    ruleset = mock_nft_str.call_args[0][0]
    assert "meta skuid 0 accept" in ruleset
    assert mock_write.call_args.kwargs["allow_root"] is True
    assert mock_write.call_args.kwargs["lan_bypass"] is False


# watchdog commands


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.state.write_lock")
@patch("pwd.getpwnam")
@patch("grp.getgrnam")
def test_start_with_bypass_user_and_group(
    mock_grp_nam,
    mock_pwd_nam,
    mock_write,
    mock_run_nft,
    mock_nft_str,
    mock_base_start,
):
    """Test start command with valid bypass users and groups."""
    mock_pwd_nam.side_effect = lambda name: (
        MagicMock(pw_uid=1001)
        if name == "user1"
        else (MagicMock(pw_uid=1002) if name == "user2" else MagicMock(pw_uid=110))
    )
    mock_grp_nam.return_value = MagicMock(gr_gid=2001)

    result = runner.invoke(app, ["start", "--split-tunnel-user", "user1,user2", "--split-tunnel-group", "group1"])
    assert result.exit_code == 0, result.output
    assert "Session active" in result.output
    # The console may wrap the line.
    assert "traffic of user user1, user user2, group group1 leaves in cleartext" in " ".join(result.output.split())

    # Assert ruleset artifact includes bypass user/group UIDs
    ruleset = mock_nft_str.call_args[0][0]
    assert "meta skuid 1001 accept" in ruleset
    assert "meta skuid 1002 accept" in ruleset
    assert "meta skgid 2001 accept" in ruleset

    # Check write_lock is called with bypass_users/bypass_groups
    kwargs_write = mock_write.call_args.kwargs
    assert kwargs_write["bypass_users"] == ["user1", "user2"]
    assert kwargs_write["bypass_groups"] == ["group1"]


@pytest.mark.parametrize("kind", ["user", "group"])
def test_old_split_tunnel_options_still_work_with_a_notice(kind):
    from ttp.commands.start import _select_split_tunnel

    with patch("ttp.commands.start.console") as console:
        assert _select_split_tunnel(kind, ["a"], ["b"]) == ["a", "b"]
        notice = console.print.call_args[0][0]
        assert f"--bypass-{kind} is deprecated: use --split-tunnel-{kind}" in notice
        assert "0.8.0" in notice
        console.reset_mock()
        assert _select_split_tunnel(kind, ["a"], None) == ["a"]
        console.print.assert_not_called()


@patch("pwd.getpwnam", side_effect=KeyError)
def test_start_with_invalid_bypass_user(mock_pwd_nam):
    """Test start command with invalid bypass user returns an error."""
    result = runner.invoke(app, ["start", "--split-tunnel-user", "nonexistentuser"])
    assert result.exit_code == 1
    assert "User 'nonexistentuser' does not exist" in result.output
    assert mock_pwd_nam.call_count >= 1


# CLI Bridges Tests


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=MagicMock(pw_uid=110))
@patch("ttp.state.write_lock")
@patch("ttp.tor_install.ensure_tor_ready")
def test_start_with_bridges_direct(
    mock_ensure,
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_base_start,
):
    """Test start command with direct --bridge option."""
    result = runner.invoke(
        app,
        [
            "start",
            "--bridge",
            "obfs4 192.0.2.1:1234 501234567890ABCDEF iat-mode=0",
            "--bridge",
            "snowflake 192.0.2.2:4321 601234567890ABCDEF",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Session active" in result.output

    # check ensure_tor_ready arguments
    kwargs_ensure = mock_ensure.call_args.kwargs
    assert kwargs_ensure["use_bridges"] is True
    assert kwargs_ensure["bridges"] == [
        "obfs4 192.0.2.1:1234 501234567890ABCDEF iat-mode=0",
        "snowflake 192.0.2.2:4321 601234567890ABCDEF",
    ]

    # check write_lock arguments
    kwargs_write = mock_write.call_args.kwargs
    assert kwargs_write["use_bridges"] is True
    assert kwargs_write["bridges"] == [
        "obfs4 192.0.2.1:1234 501234567890ABCDEF iat-mode=0",
        "snowflake 192.0.2.2:4321 601234567890ABCDEF",
    ]


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=MagicMock(pw_uid=110))
@patch("ttp.state.write_lock")
@patch("ttp.tor_install.ensure_tor_ready")
def test_start_with_bridge_file(
    mock_ensure,
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_base_start,
    tmp_path,
):
    """Test start command with --bridge-file parsing comments and empty lines."""
    bridge_file = tmp_path / "my_bridges.txt"
    bridge_file.write_text(
        "# This is a comment\n"
        "\n"
        "obfs4 192.0.2.1:1234 501234567890ABCDEF iat-mode=0\n"
        "   \n"
        "snowflake 192.0.2.2:4321 601234567890ABCDEF\n"
    )

    result = runner.invoke(app, ["start", "--bridge-file", str(bridge_file)])
    assert result.exit_code == 0, result.output
    assert "Session active" in result.output

    kwargs_ensure = mock_ensure.call_args.kwargs
    assert kwargs_ensure["use_bridges"] is True
    assert kwargs_ensure["bridges"] == [
        "obfs4 192.0.2.1:1234 501234567890ABCDEF iat-mode=0",
        "snowflake 192.0.2.2:4321 601234567890ABCDEF",
    ]


def test_start_with_invalid_bridge_format():
    """Test start command with invalid bridge format returns validation error."""
    result = runner.invoke(app, ["start", "--bridge", "obfs4_no_ip_port"])
    assert result.exit_code == 1
    assert "Invalid Bridge Line" in result.output


def test_start_use_bridges_without_bridges():
    """Test start command with --use-bridges but no bridges specified returns error."""
    result = runner.invoke(app, ["start", "--use-bridges"])
    assert result.exit_code == 1
    assert "No Bridges Provided" in result.output


# external-daemon (BYOD) mode tests


def test_start_external_daemon_watchdog_conflict():
    """Verify that passing --external-daemon and --watchdog raises a conflict error."""
    result = runner.invoke(app, ["start", "--external-daemon", "--watchdog"])
    assert result.exit_code == 1
    assert "Configuration Conflict" in result.output
    assert "ttp-tor" in result.output
    assert "--watchdog is deprecated" in result.output


class TestWatchdogSelection:
    """#318: the watchdog is part of the core, on unless it cannot run or is turned off for debugging."""

    def test_on_by_default(self, capsys):
        from ttp.commands.start import _select_watchdog

        assert _select_watchdog(None, True, external_daemon=False) is True
        assert "WARNING" not in capsys.readouterr().out

    def test_explicit_watchdog_is_deprecated_but_still_on(self, capsys):
        from ttp.commands.start import _select_watchdog

        assert _select_watchdog(True, True, external_daemon=False) is True
        assert "--watchdog is deprecated" in capsys.readouterr().out

    def test_turning_it_off_is_debug_only_and_loud(self, capsys):
        from ttp.commands.start import _select_watchdog

        assert _select_watchdog(False, False, external_daemon=False) is False
        out = capsys.readouterr().out
        assert "WARNING: watchdog turned off (debugging only)" in out

    def test_a_config_file_turning_it_off_gets_the_same_warning(self, capsys):
        from ttp.commands.start import _select_watchdog

        assert _select_watchdog(None, False, external_daemon=False) is False
        assert "debugging only" in capsys.readouterr().out

    def test_external_daemon_reports_that_it_cannot_run(self, capsys):
        from ttp.commands.start import _select_watchdog

        assert _select_watchdog(None, True, external_daemon=True) is False
        assert "Watchdog unavailable with --external-daemon" in capsys.readouterr().out

    def test_the_default_setting_is_on(self):
        from ttp.settings import WatchdogSettings

        assert WatchdogSettings().enabled is True


@patch("ttp.commands.start._is_port_listening_tcp", return_value=False)
@patch("ttp.commands.start._is_port_listening_udp", return_value=False)
def test_start_external_daemon_inactive(mock_udp, mock_tcp):
    """Verify that starting TTP in BYOD mode when ports are not active fails."""
    result = runner.invoke(app, ["start", "--external-daemon"])
    assert result.exit_code == 1
    assert "Tor Not Running" in result.output
    assert mock_tcp.call_count == 1


@patch("ttp.commands.start._is_port_listening_tcp", return_value=True)
@patch("ttp.commands.start._is_port_listening_udp", return_value=True)
@patch("pwd.getpwnam")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.state.write_lock")
@patch("ttp.tor_install.ensure_tor_ready")
def test_start_external_daemon_happy_path_manual_uid(
    mock_ensure,
    mock_lock,
    mock_run_nft,
    mock_nft_str,
    mock_pwnam,
    mock_udp,
    mock_tcp,
    mock_base_start,
):
    """Verify happy path in BYOD mode with manual --tor-uid override."""
    mock_user = MagicMock()
    mock_user.pw_uid = 101
    mock_pwnam.return_value = mock_user

    result = runner.invoke(app, ["start", "--external-daemon", "--tor-uid", "debian-tor"])
    assert result.exit_code == 0, result.output
    assert "Tor daemon detected operating under UID: 101" in result.output

    assert mock_ensure.call_count == 0
    ruleset = mock_nft_str.call_args[0][0]
    assert "meta skuid 101" in ruleset

    kwargs_lock = mock_lock.call_args.kwargs
    assert kwargs_lock["external_daemon"] is True


@patch("ttp.commands.start._is_port_listening_tcp", return_value=True)
@patch("ttp.commands.start._is_port_listening_udp", return_value=True)
@patch("ttp.commands.start._get_uid_from_port", return_value=105)
@patch("pwd.getpwuid")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.state.write_lock")
@patch("ttp.tor_install.ensure_tor_ready")
def test_start_external_daemon_happy_path_auto_uid(
    mock_ensure,
    mock_lock,
    mock_run_nft,
    mock_nft_str,
    mock_pwuid,
    mock_get_uid,
    mock_udp,
    mock_tcp,
    mock_base_start,
):
    """Verify happy path in BYOD mode with port-owner auto-detected UID."""
    mock_user = MagicMock()
    mock_user.pw_name = "debian-tor"
    mock_pwuid.return_value = mock_user

    result = runner.invoke(app, ["start", "--external-daemon"])
    assert result.exit_code == 0, result.output
    assert "Tor daemon detected operating under UID: 105" in result.output

    assert mock_get_uid.call_args[0][0] == 9041
    ruleset = mock_nft_str.call_args[0][0]
    assert "meta skuid 105" in ruleset


@patch("ttp.commands.start._is_port_listening_tcp", return_value=True)
@patch("ttp.commands.start._is_port_listening_udp", return_value=True)
@patch("ttp.commands.start._get_uid_from_port", return_value=None)
@patch("pwd.getpwnam")
@patch("ttp.firewall.apply_rules")
@patch("ttp.state.write_lock")
@patch("ttp.tor_install.ensure_tor_ready")
def test_start_external_daemon_happy_path_fallback_user(
    mock_ensure,
    mock_lock,
    mock_firewall,
    mock_pwnam,
    mock_get_uid,
    mock_udp,
    mock_tcp,
    mock_base_start,
):
    """Verify happy path in BYOD mode with fallback standard system users."""
    mock_user = MagicMock()
    mock_user.pw_uid = 110
    mock_pwnam.return_value = mock_user

    result = runner.invoke(app, ["start", "--external-daemon"])
    assert result.exit_code == 0, result.output
    assert "Tor daemon detected operating under UID: 110" in result.output

    mock_pwnam.assert_any_call(TOR_ACCOUNTS[0])


@patch("ttp.commands.start._is_port_listening_tcp", return_value=True)
@patch("ttp.commands.start._is_port_listening_udp", return_value=True)
@patch("ttp.commands.start._get_uid_from_port", return_value=None)
@patch("pwd.getpwnam", side_effect=KeyError("Not found"))
@patch("ttp.firewall.apply_rules")
@patch("ttp.state.write_lock")
@patch("ttp.tor_install.ensure_tor_ready")
def test_start_external_daemon_uid_resolution_failure(
    mock_ensure,
    mock_lock,
    mock_firewall,
    mock_pwnam,
    mock_get_uid,
    mock_udp,
    mock_tcp,
    mock_base_start,
):
    """Verify that startup fails if no Tor UID can be determined."""
    result = runner.invoke(app, ["start", "--external-daemon"])
    assert result.exit_code == 1
    assert "Tor UID Resolution Failed" in result.output


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=MagicMock(pw_uid=110))
@patch("ttp.state.write_lock")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=False)
def test_start_no_ipv6_unsupported(
    mock_ipv6,
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_base_start,
):
    """IPv6 is blocked by default (#319); --ipv6 on a host without IPv6 has no effect."""
    result = runner.invoke(app, ["start", "--ipv6"])
    assert result.exit_code == 0, result.output
    assert "--ipv6 flag has no" in result.output
    assert mock_write.call_args.kwargs["no_ipv6"] is False


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=MagicMock(pw_uid=110))
@patch("ttp.state.write_lock")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=True)
def test_start_no_ipv6_supported(
    mock_ipv6,
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_base_start,
):
    """IPv6 is blocked by default (#319), with a pointer to --ipv6."""
    result = runner.invoke(app, ["start"])
    assert result.exit_code == 0, result.output
    assert "IPv6 is blocked (the default)" in result.output
    assert "deprecated" not in result.output

    ruleset = mock_nft_str.call_args[0][0]
    assert "meta nfproto ipv6 drop" in ruleset
    assert mock_write.call_args.kwargs["no_ipv6"] is True


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=MagicMock(pw_uid=110))
@patch("ttp.state.write_lock")
@patch("ttp.tor_detect.is_ipv6_supported", return_value=True)
@pytest.mark.parametrize("flag", ["--ipv6", "--no-ipv6"])
def test_start_ipv6_opt_in_and_deprecated_no_ipv6(
    mock_ipv6,
    mock_write,
    mock_pwd,
    mock_run_nft,
    mock_nft_str,
    mock_base_start,
    flag,
):
    """--ipv6 opts in to IPv6 through Tor; --no-ipv6 still blocks, with a deprecation notice."""
    result = runner.invoke(app, ["start", flag])
    assert result.exit_code == 0, result.output
    blocked = flag == "--no-ipv6"
    assert ("--no-ipv6 is deprecated" in result.output) is blocked
    assert ("meta nfproto ipv6 drop" in mock_nft_str.call_args[0][0]) is blocked
    assert mock_write.call_args.kwargs["no_ipv6"] is blocked


# ---------------------------------------------------------------------------
# Unit tests for private helpers extracted from start_command
# ---------------------------------------------------------------------------


import typer  # noqa: E402

from ttp.commands.start import (  # noqa: E402
    _parse_bridges,
    _parse_bypass_users_groups,
    _resolve_external_tor_uid,
)


class TestParseBypassUsersGroups:
    """Unit tests for _parse_bypass_users_groups()."""

    @patch("grp.getgrnam")
    @patch("pwd.getpwnam")
    def test_single_user_and_group(self, mock_pwnam, mock_grpnam):
        mock_pwnam.return_value = types.SimpleNamespace(pw_uid=1001)
        mock_grpnam.return_value = types.SimpleNamespace(gr_gid=2001)

        users, groups, uids, gids = _parse_bypass_users_groups(["alice"], ["staff"])
        assert users == ["alice"]
        assert groups == ["staff"]
        assert uids == [1001]
        assert gids == [2001]

    @patch("pwd.getpwnam")
    def test_comma_separated_users(self, mock_pwnam):
        mock_pwnam.return_value = types.SimpleNamespace(pw_uid=1001)
        users, _, uids, _ = _parse_bypass_users_groups(["alice,bob"], None)
        assert users == ["alice", "bob"]
        assert len(uids) == 2

    @patch("pwd.getpwuid")
    def test_numeric_uid_accepted(self, mock_pwuid):
        mock_pwuid.return_value = types.SimpleNamespace(pw_uid=1234)
        _users, _, uids, _ = _parse_bypass_users_groups(["1234"], None)
        assert uids == [1234]

    @patch("pwd.getpwnam", side_effect=KeyError)
    def test_invalid_user_raises_exit(self, mock_pwnam):
        with pytest.raises(typer.Exit):
            _parse_bypass_users_groups(["nonexistent"], None)

    @patch("grp.getgrnam", side_effect=KeyError)
    def test_invalid_group_raises_exit(self, mock_grpnam):
        with pytest.raises(typer.Exit):
            _parse_bypass_users_groups(None, ["nosuchgroup"])

    def test_none_inputs_returns_empty_lists(self):
        users, groups, uids, gids = _parse_bypass_users_groups(None, None)
        assert users == []
        assert groups == []
        assert uids == []
        assert gids == []


class TestParseBridges:
    """Unit tests for _parse_bridges()."""

    def test_valid_direct_bridge(self):
        lines, use_bridges = _parse_bridges(None, ["obfs4 192.0.2.1:1234 FINGERPRINT iat-mode=0"], False)
        assert lines == ["obfs4 192.0.2.1:1234 FINGERPRINT iat-mode=0"]
        assert use_bridges is True

    def test_multiple_bridges(self):
        bridges = [
            "obfs4 192.0.2.1:1234 FP iat-mode=0",
            "snowflake 192.0.2.2:4321 FP2",
        ]
        lines, use_bridges = _parse_bridges(None, bridges, False)
        assert len(lines) == 2
        assert use_bridges is True

    def test_use_bridges_without_lines_raises_exit(self):
        with pytest.raises(typer.Exit):
            _parse_bridges(None, None, True)

    def test_invalid_bridge_format_raises_exit(self):
        with pytest.raises(typer.Exit):
            _parse_bridges(None, ["notabridgeline"], False)

    def test_bridge_file_parsed_correctly(self, tmp_path):
        bf = tmp_path / "bridges.txt"
        bf.write_text("# comment\n\nobfs4 192.0.2.1:1234 FP iat-mode=0\n   \nsnowflake 192.0.2.2:4321 FP2\n")
        lines, use_bridges = _parse_bridges(bf, None, False)
        assert lines == [
            "obfs4 192.0.2.1:1234 FP iat-mode=0",
            "snowflake 192.0.2.2:4321 FP2",
        ]
        assert use_bridges is True

    def test_missing_bridge_file_raises_exit(self, tmp_path):
        missing = tmp_path / "missing.txt"
        with pytest.raises(typer.Exit):
            _parse_bridges(missing, None, False)

    def test_no_bridges_no_use_bridges_returns_empty(self):
        lines, use_bridges = _parse_bridges(None, None, False)
        assert lines == []
        assert use_bridges is False


class TestResolveExternalTorUid:
    """Unit tests for _resolve_external_tor_uid()."""

    @patch("pwd.getpwnam")
    def test_manual_override_by_name(self, mock_pwnam):
        mock_pwnam.return_value = types.SimpleNamespace(pw_uid=101)
        result = _resolve_external_tor_uid(9041, "debian-tor")
        assert result == "101"

    def test_manual_override_numeric(self):
        result = _resolve_external_tor_uid(9041, "999")
        assert result == "999"

    @patch("pwd.getpwnam", side_effect=KeyError)
    def test_manual_override_nonexistent_user_raises_exit(self, mock_pwnam):
        with pytest.raises(typer.Exit):
            _resolve_external_tor_uid(9041, "nosuchuser")

    @patch("pwd.getpwuid")
    @patch("ttp.commands.start._get_uid_from_port", return_value=105)
    def test_autodetect_via_port(self, mock_port, mock_pwuid):
        mock_pwuid.return_value = types.SimpleNamespace(pw_name="debian-tor")
        result = _resolve_external_tor_uid(9041, None)
        assert result == "105"

    @patch("pwd.getpwuid")
    @patch("ttp.commands.start._get_uid_from_port", return_value=0)
    def test_autodetect_skips_root_uid(self, mock_port, mock_pwuid):
        # UID 0 (root) is not a valid Tor user - skip to next step
        mock_pwuid.return_value = types.SimpleNamespace(pw_name="root")
        with patch("pwd.getpwnam") as mock_pwnam:
            mock_pwnam.return_value = types.SimpleNamespace(pw_uid=110)
            result = _resolve_external_tor_uid(9041, None)
            # Should fall through to fallback user "tor"
            assert result == "110"

    @patch("ttp.commands.start._get_uid_from_port", return_value=None)
    @patch("pwd.getpwnam")
    def test_fallback_to_debian_tor(self, mock_pwnam, mock_port):
        mock_pwnam.side_effect = lambda u: (
            (_ for _ in ()).throw(KeyError("not found")) if u == "tor" else types.SimpleNamespace(pw_uid=110)
        )
        result = _resolve_external_tor_uid(9041, None)
        assert result == "110"

    @patch("ttp.commands.start._get_uid_from_port", return_value=None)
    @patch("pwd.getpwnam", side_effect=KeyError)
    def test_all_steps_fail_raises_exit(self, mock_pwnam, mock_port):
        with pytest.raises(typer.Exit):
            _resolve_external_tor_uid(9041, None)


@pytest.mark.parametrize(
    "username",
    [
        pytest.param("victor", id="victor"),
        pytest.param("actor", id="actor"),
        pytest.param("contractor", id="contractor"),
        pytest.param("factory", id="factory"),
        pytest.param("tor-backup", id="tor-backup"),
        pytest.param("torproject", id="torproject"),
    ],
)
def test_byod_uid_detection_requires_an_exact_tor_account_name(username: str) -> None:
    """A name merely containing "tor" must not earn the cleartext exemption.

    The UID accepted here is emitted as `meta skuid <uid> accept` in both the
    NAT redirect chain and the fail-closed filter chain, so the account's
    entire outbound traffic bypasses Tor for the whole session.
    """
    with (
        patch("ttp.commands.start._get_uid_from_port", return_value=4242),
        patch("pwd.getpwuid", return_value=types.SimpleNamespace(pw_name=username)),
        patch("pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110)),
    ):
        # Falls through to the known-usernames fallback, never to 4242.
        assert _resolve_external_tor_uid(9041, None) == "110"


# ---------------------------------------------------------------------------
# _parse_bridges and the bypass parser: operator input that is wrong must be
# refused with a message, never carried into the generated torrc or the
# firewall's exemption list.
# ---------------------------------------------------------------------------


def test_bridge_file_with_an_invalid_line_is_refused(tmp_path) -> None:
    bridge_file = tmp_path / "bridges.txt"
    bridge_file.write_text("192.0.2.10:9001\njust some words here\n", encoding="utf-8")

    with pytest.raises(typer.Exit) as exc:
        _parse_bridges(bridge_file, None, False)
    assert exc.value.exit_code == 1


def test_bridge_file_with_a_multiline_value_is_refused(tmp_path) -> None:
    """Each physical line is validated, so the file path was never injectable.

    Pinned here so it stays that way.
    """
    bridge_file = tmp_path / "bridges.txt"
    bridge_file.write_text("obfs4 192.0.2.10:9001 cert=A\nControlPort 9051\n", encoding="utf-8")

    with pytest.raises(typer.Exit):
        _parse_bridges(bridge_file, None, False)


def test_an_unreadable_bridge_file_is_reported(tmp_path) -> None:
    missing = tmp_path / "nope" / "bridges.txt"

    with pytest.raises(typer.Exit) as exc:
        _parse_bridges(missing, None, False)
    assert exc.value.exit_code == 1


def test_a_valid_bridge_file_is_accepted(tmp_path) -> None:
    bridge_file = tmp_path / "bridges.txt"
    bridge_file.write_text("# a comment\n\n192.0.2.10:9001\nobfs4 192.0.2.11:9002 cert=AAAA\n", encoding="utf-8")

    bridges, use_bridges = _parse_bridges(bridge_file, None, False)

    assert use_bridges is True
    assert bridges == ["192.0.2.10:9001", "obfs4 192.0.2.11:9002 cert=AAAA"]


def test_byod_uid_detection_ignores_a_uid_with_no_passwd_entry() -> None:
    """A UID that is not in the passwd database names no account to trust."""
    with (
        patch("ttp.commands.start._get_uid_from_port", return_value=4242),
        patch("pwd.getpwuid", side_effect=KeyError(4242)),
        patch("pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110)),
    ):
        assert _resolve_external_tor_uid(9041, None) == "110"


@patch("ttp.firewall.table_fingerprint", return_value="f" * 64)
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_records_the_fingerprint_of_the_table_it_applied(
    mock_write, mock_pwd, mock_run_nft, mock_nft_str, mock_fp, mock_base_start
):
    """#80: without it the watchdog could only check chain names, and a flushed table passed."""
    result = runner.invoke(app, ["start"])
    assert result.exit_code == 0, result.output
    assert mock_write.call_args.kwargs["table_fingerprint"] == "f" * 64


@pytest.mark.parametrize(
    "scenario",
    [
        "settings",
        "recipient_without_enable",
        "recipient_missing",
        "agent_failed",
        "accepted",
        "inconclusive",
        "negative",
        "unknown_containment",
    ],
)
@patch("ttp.firewall.apply_rules")
@patch("ttp.state.write_lock")
def test_start_notification_and_degraded_outcomes(mock_write, mock_firewall, mock_base_start, monkeypatch, scenario):
    from unittest.mock import Mock

    from ttp.commands import start
    from ttp.evidence import Diagnostic, ExitCode, Result
    from ttp.notifications import service
    from ttp.settings import SettingsError

    recipient = Mock(return_value={"uid": 1000, "gid": 1000, "login_session": "2"})
    agent = Mock()
    emission = Mock(return_value=Result())
    monkeypatch.setattr(service, "recipient", recipient)
    monkeypatch.setattr(service, "start_agent", agent)
    monkeypatch.setattr(service, "emit", emission)
    args = ["--quiet", "start", "--notifications"]
    expected = 0
    if scenario == "settings":
        monkeypatch.setattr(start, "load_settings", Mock(side_effect=SettingsError("bad config")))
        expected = 1
    elif scenario == "recipient_without_enable":
        args = ["start", "--notification-user", "alice"]
        expected = 2
    elif scenario == "recipient_missing":
        recipient.side_effect = service.NotificationError("No graphical session")
        expected = 9
    elif scenario == "agent_failed":
        agent.side_effect = service.NotificationError("Agent not ready")
        expected = 9
    elif scenario == "inconclusive":
        monkeypatch.setattr(
            start, "_verify_tor", lambda **kwargs: Verification(VerificationState.INCONCLUSIVE, "probe.timeout")
        )
        expected = 3
    elif scenario == "negative":
        monkeypatch.setattr(
            start, "_verify_tor", lambda **kwargs: Verification(VerificationState.NEGATIVE, "tor.negative")
        )
        monkeypatch.setattr(
            "ttp.session_report.request_emergency",
            lambda *args: Result().add(
                Diagnostic(ExitCode.EMERGENCY_VERIFIED, "verified", "firewall", "contain", "Verified")
            ),
        )
        expected = 7
    elif scenario == "unknown_containment":
        monkeypatch.setattr(start, "emergency_latched", Mock(side_effect=StateError("record corrupt")))
        expected = 8
    result = runner.invoke(app, args)
    assert result.exit_code == expected, (result.output, result.exception)
    if scenario in ("settings", "recipient_without_enable"):
        mock_firewall.assert_not_called()
    else:
        assert mock_write.call_args.kwargs["settings"]["notifications"]["enabled"]
        expected_event = {
            "inconclusive": "inconclusive",
            "negative": "emergency_verified",
            "unknown_containment": "containment_unconfirmed",
        }.get(scenario, "started")
        assert emission.call_args.args[1] == expected_event
    if scenario == "recipient_missing":
        agent.assert_not_called()
        assert "notifications.recipient_unavailable" in result.output


@pytest.mark.parametrize(
    ("cli", "configured", "chosen"),
    [([], "alice", "alice"), (["--notification-user", "bob"], "alice", "bob"), ([], None, None)],
)
@patch("ttp.firewall.apply_rules", return_value=100)
@patch("ttp.state.write_lock")
def test_notifications_user_from_the_config_file_when_the_cli_names_none(
    mock_write, mock_firewall, mock_base_start, monkeypatch, cli, configured, chosen
):
    """ttp.service has no SUDO_UID: notifications.user names the recipient, --notification-user wins."""
    from unittest.mock import Mock

    from ttp.commands import start
    from ttp.notifications import service
    from ttp.settings import LoadedSettings, Settings

    loaded = LoadedSettings(Settings(), {}, configured)
    monkeypatch.setattr(start, "load_settings", Mock(return_value=loaded))
    recipient = Mock(return_value={"uid": 1000, "gid": 1000, "login_session": "2"})
    monkeypatch.setattr(service, "recipient", recipient)
    monkeypatch.setattr(service, "start_agent", Mock())
    monkeypatch.setattr(service, "emit", Mock(return_value=Result()))

    result = runner.invoke(app, ["start", "--notifications", *cli])

    assert result.exit_code == 0, (result.output, result.exception)
    recipient.assert_called_once_with(chosen)


# interrupted start (L01)


def _interrupt(*args, **kwargs):
    """SIGINT arriving inside whatever start is doing at that moment."""
    from ttp.commands import lifecycle

    lifecycle.signal_handler(2, None)


@pytest.fixture
def undo_mocks(monkeypatch):
    """What `stop --restore-only` touches, recorded instead of run."""
    from ttp.runtime_records import RecordStore

    mocks = types.SimpleNamespace(
        destroy=MagicMock(), restore_dns=MagicMock(), stop_tor=MagicMock(), close=MagicMock(return_value=0)
    )
    monkeypatch.setattr("ttp.firewall.destroy_rules", mocks.destroy)
    monkeypatch.setattr("ttp.dns.restore_dns", mocks.restore_dns)
    monkeypatch.setattr("ttp.tor_install.stop_tor_service", mocks.stop_tor)
    monkeypatch.setattr("ttp.firewall.close_redirected_sockets", mocks.close)
    monkeypatch.setattr("ttp.tor_control.graceful_shutdown", MagicMock(return_value=False))
    monkeypatch.setattr("ttp.watchdog.stop_watchdog", MagicMock())
    monkeypatch.setattr("ttp.state.delete_lock", MagicMock())
    monkeypatch.setattr("ttp.state.write_stop_marker", MagicMock())
    store = MagicMock(spec=RecordStore)
    monkeypatch.setattr("ttp.runtime_records.session_store", lambda: store)
    return mocks


@pytest.mark.parametrize(
    "target",
    [
        pytest.param("ttp.tor_install.ensure_tor_ready", id="tor-setup"),
        pytest.param("ttp.firewall.runner._run_nft_string", id="rules-load"),
        pytest.param("ttp.dns.apply_dns", id="dns-overlay"),
    ],
)
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
def test_a_start_interrupted_before_its_session_is_recorded_is_undone(
    _pw, _nft, target, undo_mocks, mock_base_start, monkeypatch
):
    """Ctrl-C or SIGTERM between Tor setup and the session record.

    The handler used to call do_stop, which returns at once without a lock: the
    table, the overlay and Tor stayed, `ttp stop` said "No active session
    found", `ttp status` said INACTIVE, and start exited 0, so a script that
    trusted it ran on believing it was protected. Now everything start did is
    undone as `stop --restore-only` would, and it exits 1.
    """
    # patch(), not monkeypatch: mock_base_start patches some of these targets,
    # and monkeypatch would put its mock back after the fixture removed it.
    with patch("ttp.firewall.runner._run_nft_string"), patch(target, side_effect=_interrupt):
        result = runner.invoke(app, ["start"])

    assert result.exit_code == 1, result.output
    assert "undoing its changes" in result.output
    assert "Network restored" in result.output
    # Before removing the rules, as stop does: a redirected connection opened
    # during the start must not retransmit in cleartext once they are gone.
    assert undo_mocks.close.call_count == 1
    assert undo_mocks.destroy.call_count == 1
    assert undo_mocks.stop_tor.call_count == 1
    # The overlay may be half applied: it is found on the host, not in a backup.
    undo_mocks.restore_dns.assert_called_once_with(None)


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_a_start_interrupted_after_its_session_is_recorded_stops_it(
    _write, _pw, _nft, _nfts, undo_mocks, mock_base_start, monkeypatch
):
    """Interrupted during verification: the recorded session is stopped, and start exits 1, not 0."""
    monkeypatch.setattr("ttp.session_safety.emergency_latched", lambda lock: False)
    stop = MagicMock()
    monkeypatch.setattr("ttp.commands.lifecycle.do_stop", stop)

    with patch("ttp.commands.start._verify_tor", side_effect=_interrupt):
        result = runner.invoke(app, ["start", "--no-watchdog"])

    assert result.exit_code == 1, result.output
    stop.assert_called_once()
    assert "Session active" not in result.output


@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_an_interrupted_start_with_latched_emergency_keeps_it(
    _write, _pw, _nft, _nfts, undo_mocks, mock_base_start, monkeypatch
):
    """Emergency containment holds until an explicit `ttp stop`, Ctrl-C included."""
    monkeypatch.setattr("ttp.session_safety.emergency_latched", lambda lock: True)
    stop = MagicMock()
    monkeypatch.setattr("ttp.commands.lifecycle.do_stop", stop)

    with patch("ttp.commands.start._verify_tor", side_effect=_interrupt):
        result = runner.invoke(app, ["start", "--no-watchdog"])

    assert result.exit_code == 8, result.output
    stop.assert_not_called()
    assert undo_mocks.destroy.call_count == 0


@patch("ttp.firewall.table_fingerprint", return_value=None)
@patch("ttp.firewall.destroy_rules")
@patch("ttp.firewall.runner._run_nft_string")
@patch("ttp.firewall.runner._run_nft")
@patch("ttp.firewall.runner.pwd.getpwnam", return_value=types.SimpleNamespace(pw_uid=110))
@patch("ttp.state.write_lock")
def test_start_rolls_back_when_it_cannot_read_back_its_table(
    mock_write, mock_pwd, mock_run_nft, mock_nft_str, mock_destroy, mock_fp, mock_base_start
):
    """Recording no fingerprint would leave the watchdog nothing to compare (#80)."""
    result = runner.invoke(app, ["start"])
    assert result.exit_code == 1, result.output
    mock_write.assert_not_called()
    mock_destroy.assert_called()


class TestVerifyExternalListeners:
    """BYOD redirects everything to two unprivileged ports: only Tor may hold them."""

    @staticmethod
    def _run(tcp_owner, udp_owner):
        from ttp.commands._tor_setup import verify_external_listeners

        with (
            patch("ttp.commands._ports.get_uid_from_port", return_value=tcp_owner),
            patch("ttp.commands._ports.get_uid_from_udp_port", return_value=udp_owner),
        ):
            verify_external_listeners(9041, 9054, "110")

    def test_tor_owns_both_ports(self):
        self._run(110, 110)

    @pytest.mark.parametrize(("tcp_owner", "udp_owner"), [(1000, 110), (110, 1000), (None, 110), (110, None)])
    def test_another_or_unknown_owner_is_refused(self, tcp_owner, udp_owner):
        with pytest.raises(typer.Exit):
            self._run(tcp_owner, udp_owner)


class TestRemoteSessionPreflight:
    """#329: the LAN bypass is closed by default, and a start that would cut its own session is refused."""

    @pytest.fixture
    def peer(self, monkeypatch):
        from ttp import remote_session

        def set_peer(address, inbound=()):
            monkeypatch.setattr(remote_session, "remote_peer", lambda: remote_session.RemotePeer(address, "test"))
            monkeypatch.setattr(remote_session, "inbound_connections", lambda: list(inbound))

        return set_peer

    def _start(self, *flags):
        with (
            patch("ttp.commands.start.check_session_state", side_effect=AssertionError("passed the preflight")),
            patch("ttp.commands.start.setup_managed_tor") as tor,
        ):
            result = runner.invoke(app, ["start", *flags])
        tor.assert_not_called()
        return result

    def test_a_public_ssh_session_is_refused_before_anything_changes(self, peer):
        peer("203.0.113.7")
        result = self._start()
        assert result.exit_code == 1
        assert "Remote Session Would Be Cut" in result.output

    def test_a_lan_ssh_session_is_refused_without_the_bypass(self, peer):
        peer("192.168.1.9")
        result = self._start()
        assert result.exit_code == 1
        assert "--lan-bypass" in result.output

    def test_a_lan_ssh_session_is_kept_with_the_bypass(self, peer):
        peer("192.168.1.9")
        result = self._start("--lan-bypass")
        assert isinstance(result.exception, AssertionError)  # reached the next step
        assert "LAN bypass open" in result.output

    def test_allow_root_keeps_ssh_because_sshd_accepts_as_root(self, peer):
        peer("203.0.113.7", inbound=[(22, "203.0.113.7", 50000)])
        result = self._start("--allow-root")
        assert isinstance(result.exception, AssertionError)
        assert "may be cut, unless their server runs as an exempted account" in " ".join(result.output.split())

    def test_a_bypass_user_does_not_keep_ssh(self, peer, monkeypatch):
        monkeypatch.setattr("ttp.commands._tor_setup.pwd.getpwnam", lambda name: types.SimpleNamespace(pw_uid=1000))
        peer("203.0.113.7")
        result = self._start("--split-tunnel-user", "alice")
        assert result.exit_code == 1
        assert "Remote Session Would Be Cut" in result.output

    def test_other_inbound_connections_are_listed(self, peer):
        peer("127.0.0.1", inbound=[(8080, "192.168.1.9", 50000)])
        result = self._start()
        assert isinstance(result.exception, AssertionError)
        assert "will be cut: 192.168.1.9:50000 -> port 8080" in " ".join(result.output.split())

    def test_the_two_lan_options_contradict_each_other(self):
        result = runner.invoke(app, ["start", "--lan-bypass", "--no-lan-bypass"])
        assert result.exit_code == 2
        assert "contradict" in result.output

    def test_no_lan_bypass_is_deprecated(self):
        from ttp.commands.start import _select_lan_bypass

        with patch("ttp.commands.start.console") as console:
            _select_lan_bypass(False, True)
        assert "--no-lan-bypass is deprecated" in console.print.call_args[0][0]

    def test_the_firewall_default_is_closed(self):
        import inspect

        from ttp.firewall.runner import apply_rules

        assert inspect.signature(apply_rules).parameters["lan_bypass"].default is False
