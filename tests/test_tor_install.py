# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Tests for ttp.tor_install - Tor installation and service management.

All tests mock subprocess.run, shutil.which, and system paths.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import typer

from ttp import tor_config, tor_install, tor_service
from ttp.exceptions import TorError
from ttp.paths import resolve
from ttp.tor_detect import is_selinux_module_installed
from ttp.tor_install import (
    TTP_SERVICE_NAME,
    _get_distro_install_command,
    _write_service_unit,
    ensure_pluggable_transports,
    ensure_tor_ready,
    generate_torrc,
    remove_selinux_module,
    setup_selinux_if_needed,
    start_tor_service,
    stop_tor_service,
)


@pytest.fixture(autouse=True)
def _tor_account_is_a_system_account():
    """Make the detected Tor account look like a real system account.

    ensure_tor_ready refuses to run managed Tor as a non-system account, and
    the fixtures here use distro names (debian-tor, toranon) that need not
    exist on the machine running the suite.
    """
    with patch("pwd.getpwnam", return_value=MagicMock(pw_uid=964, pw_gid=964)):
        yield


def _stub_lookup(value):
    """
    Patch the trusted binary lookup in every module that performs one.

    These tests used to patch ``shutil.which`` on the shared ``shutil`` module,
    which happened to affect all callers at once. Each module now binds
    ``resolve_optional`` locally, so the equivalent is an explicit set.
    """
    from contextlib import ExitStack

    stack = ExitStack()
    for module in (
        "ttp.system_info",
        "ttp.selinux",
        "ttp.tor_detect",
        "ttp.tor_install",
        "ttp.tor_config",
    ):
        try:
            stack.enter_context(
                patch(
                    f"{module}.resolve_optional",
                    side_effect=((lambda binary: None) if value is None else (lambda binary: f"/usr/sbin/{binary}")),
                )
            )
        except AttributeError:
            pass
    return stack


# Volatile Service Unit


@pytest.fixture(autouse=True)
def _chown_without_root():
    """Only root can give a file away; the owner a test is about is read from this mock."""
    with patch.object(tor_config.os, "fchown") as fchown:
        yield fchown


@patch("ttp.tor_service.resolve_optional", return_value="/usr/bin/tor")
def test_write_service_unit(mock_resolve, tmp_path: Path):
    """
    _write_service_unit writes a valid systemd unit to the expected path.

    resolve_optional is stubbed rather than left live: the ExecStart path is
    whatever the host has, and asserting on /usr/bin/tor would make this test
    fail on a distribution that ships it in /usr/sbin.
    """
    fake_path = tmp_path / "ttp-tor.service"

    with patch.object(tor_service, "TTP_SERVICE_PATH", fake_path):
        _write_service_unit("debian-tor")

    assert fake_path.exists()
    content = fake_path.read_text()
    assert "ExecStartPre=+/bin/mkdir -p" in content
    assert "chown -R" not in content
    # Root changes nothing by name below a directory the Tor account can write.
    assert "/usr/bin/find" not in content
    assert content.count("/bin/chown") == 1 and "/bin/chown debian-tor:debian-tor /var/lib/tor\n" in content
    assert "Slice=ttp-tor.slice\n" in content
    assert "/var/lib/tor/ttp" in content
    assert "/run/tor/ttp" in content
    assert "ExecStart=/usr/bin/tor -f" in content
    assert "--RunAsDaemon 0" in content
    assert "Type=notify" in content
    assert "LimitNOFILE=32768" in content


# Service Management


@patch("ttp.tor_service.subprocess.run")
@patch("ttp.tor_service._write_service_unit")
@patch("ttp.tor_service.generate_torrc")
def test_start_tor_service(mock_generate, mock_write_unit, mock_run):
    """start_tor_service generates torrc, writes unit, reloads, and starts."""
    mock_generate.return_value = Path("/run/tor/ttp/torrc")
    mock_run.return_value = MagicMock(returncode=0)

    start_tor_service("tor")

    mock_generate.assert_called_once_with(
        "tor",
        transport_port=9041,
        dns_port=9054,
        use_bridges=False,
        bridges=None,
        disable_ipv6=False,
    )
    mock_write_unit.assert_called_once_with("tor")
    assert mock_run.call_count == 2
    mock_run.assert_any_call(
        [resolve("systemctl"), "daemon-reload"],
        capture_output=True,
        text=True,
        check=True,
    )
    mock_run.assert_any_call(
        [resolve("systemctl"), "restart", TTP_SERVICE_NAME],
        capture_output=True,
        text=True,
        check=True,
    )


def test_generate_torrc_doh_mitigation(tmp_path: Path):
    """generate_torrc maps the DoH canary and resolvers to 0.0.0.0."""
    runtime_dir = tmp_path / "run/tor"
    cache_dir = tmp_path / "lib/cache"
    torrc_path = runtime_dir / "torrc"

    with (
        patch.object(tor_config, "TOR_RUNTIME_DIR", runtime_dir),
        patch.object(tor_config, "TOR_CACHE_DIR", cache_dir),
    ):
        generate_torrc("debian-tor")
        assert torrc_path.exists()
        content = torrc_path.read_text()
        assert "MapAddress use-application-dns.net 0.0.0.0" in content
        assert "MapAddress cloudflare-dns.com 0.0.0.0" in content
        assert "MapAddress dns.google 0.0.0.0" in content


def test_generate_torrc_creates_file(tmp_path: Path):
    """generate_torrc generates a valid torrc file with target ports."""
    runtime_dir = tmp_path / "run/tor"
    cache_dir = tmp_path / "lib/cache"
    torrc_path = runtime_dir / "torrc"

    with (
        patch.object(tor_config, "TOR_RUNTIME_DIR", runtime_dir),
        patch.object(tor_config, "TOR_CACHE_DIR", cache_dir),
    ):
        generate_torrc("debian-tor", transport_port=9041, dns_port=9054)

        assert torrc_path.exists()
        content = torrc_path.read_text()

        assert f"DataDirectory {cache_dir}" in content
        assert "TransPort 9041" in content
        assert "DNSPort 9054" in content
        assert "SocksPort 0" in content
    assert stat.S_IMODE(cache_dir.stat().st_mode) == 0o700


@patch("ttp.tor_service.subprocess.run")
def test_start_tor_service_failure(mock_run):
    """start_tor_service raises TorError if systemctl fails."""
    mock_run.side_effect = subprocess.CalledProcessError(1, "systemctl", stderr="Failed to restart")

    with (
        patch("ttp.tor_service._write_service_unit"),
        patch("ttp.tor_service.generate_torrc"),
        pytest.raises(TorError, match="Failed to start 'ttp-tor'"),
    ):
        start_tor_service("tor")


# ---------------------------------------------------------------------------
# A Tor that dies at startup must be reported as one
#
# See issue #49. The unit was `Type=simple`, so `systemctl restart` returned 0
# the moment the process was forked. A Tor that then exited - a fatal config
# error, a listener it could not bind, an unusable DataDirectory - left
# `check=True` with nothing to raise on. `ttp start` printed "found (vX),
# managed via system service", applied the nftables rules and the DNS overlay
# against a daemon that was already gone, and only noticed 60s later in
# `wait_for_bootstrap`, as a progress bar pinned at 0% that reads as a slow
# network rather than a dead daemon.
#
# `Type=notify` makes systemd wait for Tor's own readiness signal, so the
# failure arrives from `systemctl restart` itself - before step 2 of `start`,
# which is where the first firewall rule is written.


def test_the_unit_waits_for_tor_to_signal_readiness():
    """`Type=simple` cannot fail: it reports success at fork.

    Tor signals readiness through sd_notify when run with `--RunAsDaemon 0`,
    which is how this unit already invokes it, and which is what Fedora's own
    `tor.service` relies on.
    """
    content = _build_service_unit_content(tor_user="debian-tor", tor_bin="/usr/sbin/tor")
    assert "Type=notify" in content
    assert "Type=simple" not in content


def test_the_unit_accepts_the_readiness_signal_the_way_the_distro_unit_does():
    """Mirrors `NotifyAccess=all` from Fedora's stock tor.service.

    The default (`main`) would be stricter, and Tor does notify from its main
    process - but the stock unit is the configuration known to work on the
    distributions TTP targets, and this is not something the test suite can
    verify without a live systemd.
    """
    content = _build_service_unit_content(tor_user="debian-tor", tor_bin="/usr/sbin/tor")
    assert "NotifyAccess=all" in content


@patch("ttp.tor_service.subprocess.run")
def test_a_tor_that_dies_at_startup_names_the_reason(mock_run):
    """The journal holds the reason; the exception must carry it."""
    journal = (
        "Tor 0.4.9.11 running on Linux...\n"
        "[warn] Could not bind to 127.0.0.1:9054: Permission denied\n"
        "[warn] Failed to parse/validate config: Failed to bind one of the listener ports.\n"
        "[err] Reading config failed--see warnings above."
    )

    def run(argv, **kwargs):
        if "journalctl" in argv[0]:
            return MagicMock(returncode=0, stdout=journal, stderr="")
        raise subprocess.CalledProcessError(1, argv, stderr="Job for ttp-tor.service failed.")

    mock_run.side_effect = run

    with (
        patch("ttp.tor_service._write_service_unit"),
        patch("ttp.tor_service.generate_torrc"),
        patch("ttp.tor_service.resolve_optional", return_value="/usr/bin/journalctl"),
        pytest.raises(TorError) as excinfo,
    ):
        start_tor_service("tor")

    message = str(excinfo.value)
    assert "Could not bind to 127.0.0.1:9054: Permission denied" in message
    assert "Job for ttp-tor.service failed." in message


@patch("ttp.tor_service.subprocess.run")
def test_the_journal_is_read_for_our_unit_only(mock_run):
    """A tail of the whole journal would bury the reason in unrelated logs."""
    seen: list[list[str]] = []

    def run(argv, **kwargs):
        seen.append(argv)
        if "journalctl" in argv[0]:
            return MagicMock(returncode=0, stdout="", stderr="")
        raise subprocess.CalledProcessError(1, argv, stderr="boom")

    mock_run.side_effect = run

    with (
        patch("ttp.tor_service._write_service_unit"),
        patch("ttp.tor_service.generate_torrc"),
        patch("ttp.tor_service.resolve_optional", return_value="/usr/bin/journalctl"),
        pytest.raises(TorError),
    ):
        start_tor_service("tor")

    journal_calls = [argv for argv in seen if "journalctl" in argv[0]]
    assert journal_calls, "the failure was reported without consulting the journal"
    assert "-u" in journal_calls[0]
    assert f"{TTP_SERVICE_NAME}.service" in journal_calls[0]


@patch("ttp.tor_service.subprocess.run")
def test_the_failure_is_still_reported_without_journalctl(mock_run):
    """No journalctl is a degraded message, never a lost error.

    And no attempt to run one either: `resolve` refuses a binary that is
    absent or unsafely owned, so falling back to a bare path would execute
    whatever sits there.
    """
    seen: list[list[str]] = []

    def run(argv, **kwargs):
        seen.append(argv)
        raise subprocess.CalledProcessError(1, argv, stderr="Failed to restart")

    mock_run.side_effect = run

    with (
        patch("ttp.tor_service._write_service_unit"),
        patch("ttp.tor_service.generate_torrc"),
        patch("ttp.tor_service.resolve_optional", return_value=None),
        pytest.raises(TorError, match="Failed to restart"),
    ):
        start_tor_service("tor")

    assert not [argv for argv in seen if "journalctl" in argv[0]], (
        "journalctl was executed although the trusted lookup found none"
    )


@patch("ttp.tor_service.subprocess.run")
def test_a_journalctl_that_fails_does_not_mask_the_start_failure(mock_run):
    """The diagnostic is best-effort; the error it decorates is not."""

    def run(argv, **kwargs):
        if "journalctl" in argv[0]:
            raise OSError("journalctl exploded")
        raise subprocess.CalledProcessError(1, argv, stderr="Job for ttp-tor.service failed.")

    mock_run.side_effect = run

    with (
        patch("ttp.tor_service._write_service_unit"),
        patch("ttp.tor_service.generate_torrc"),
        patch("ttp.tor_service.resolve_optional", return_value="/usr/bin/journalctl"),
        pytest.raises(TorError, match=re.escape("Job for ttp-tor.service failed.")),
    ):
        start_tor_service("tor")


@patch("ttp.tor_service.subprocess.run")
def test_stop_tor_service(mock_run, tmp_path: Path):
    """stop_tor_service stops the unit and deletes the volatile file."""
    fake_path = tmp_path / "ttp-tor.service"
    fake_path.write_text("unit")

    with patch.object(tor_service, "TTP_SERVICE_PATH", fake_path):
        stop_tor_service()

        assert not fake_path.exists()
        assert mock_run.call_count == 2
        mock_run.assert_any_call(
            [resolve("systemctl"), "stop", TTP_SERVICE_NAME],
            capture_output=True,
            text=True,
            check=False,
        )
        mock_run.assert_any_call(
            [resolve("systemctl"), "daemon-reload"],
            capture_output=True,
            text=True,
            check=False,
        )


# Torrc Generation


# Package Installation


# SELinux policy management


def test_is_selinux_module_installed_true():
    """is_selinux_module_installed returns True if module listed in semodule -l.

    The stdout here is the shape `semodule -l` actually produces: one bare
    module name per line. It used to be `"ttp_tor_policy  1.2"`, which no
    policycoreutils in support has printed for years - so this test was green
    against output no host could produce. See issue #50.
    """
    with (
        _stub_lookup("/usr/sbin/semodule"),
        patch("ttp.tor_detect.subprocess.run") as mock_run,
    ):
        mock_run.return_value = MagicMock(returncode=0, stdout="other_mod\nttp_tor_policy\ntor\n")
        assert is_selinux_module_installed() is True


def test_is_selinux_module_installed_false():
    """is_selinux_module_installed returns False if module not listed."""
    with (
        _stub_lookup("/usr/sbin/semodule"),
        patch("ttp.tor_detect.subprocess.run") as mock_run,
    ):
        mock_run.return_value = MagicMock(returncode=0, stdout="other_mod\ntor\n")
        assert is_selinux_module_installed() is False


@patch("ttp.tor_detect.is_selinux_module_installed", return_value=False)
@patch("ttp.tor_detect.is_selinux_enforcing", return_value=True)
@patch("ttp.tor_detect.is_fedora_family", return_value=True)
@patch("ttp.selinux.Path.exists", return_value=True)
@patch("ttp.selinux.tempfile.TemporaryDirectory")
@patch("ttp.selinux.subprocess.run")
def test_setup_selinux_if_needed_installs(
    mock_run,
    mock_tempdir,
    mock_exists,
    mock_fedora,
    mock_enforcing,
    mock_installed,
):
    """setup_selinux_if_needed compiles and installs module on Fedora if enforcing and not installed."""
    mock_run.return_value = MagicMock(returncode=0)
    mock_tempdir.return_value.__enter__.return_value = "/tmp/fake"
    setup_selinux_if_needed()

    assert any(resolve("checkmodule") in str(c) for c in mock_run.call_args_list)
    assert any(resolve("semodule_package") in str(c) for c in mock_run.call_args_list)
    assert any(resolve("semodule") in str(c) and "-i" in str(c) for c in mock_run.call_args_list)


@patch("ttp.tor_detect.is_selinux_module_installed", return_value=True)
@patch("ttp.tor_detect.is_selinux_enforcing", return_value=True)
@patch("ttp.tor_detect.is_fedora_family", return_value=True)
def test_setup_selinux_if_needed_skips_if_installed(mock_fedora, mock_enforcing, mock_installed):
    """setup_selinux_if_needed does nothing if the current policy is loaded.

    `mock_installed` only says a module by that name is loaded; the stamp says
    which revision it is. Both are needed for the skip.
    """
    with (
        patch("ttp.selinux.recorded_policy_version", return_value="9.9"),
        patch("ttp.selinux.shipped_policy_version", return_value="9.9"),
        patch("ttp.selinux.subprocess.run") as mock_run,
    ):
        setup_selinux_if_needed()
        mock_run.assert_not_called()


@patch("ttp.tor_detect.is_selinux_module_installed", return_value=True)
@patch("ttp.selinux.subprocess.run")
def test_remove_selinux_module(mock_run, mock_installed):
    """remove_selinux_module runs semodule -r if installed.

    The which() mock must target ttp.selinux, not ttp.tor_detect: patching the
    wrong module left the real filesystem probe in place, so this test passed on
    a Fedora workstation and failed on every CI runner without SELinux tooling.
    """
    mock_run.return_value = MagicMock(returncode=0)
    remove_selinux_module()
    assert any(resolve("semodule") in str(c) and "-r" in str(c) for c in mock_run.call_args_list)


@patch("ttp.tor_detect.is_selinux_module_installed", return_value=False)
def test_remove_selinux_module_skips(mock_installed):
    """remove_selinux_module does nothing if module is not installed."""
    with patch("ttp.selinux.subprocess.run") as mock_run:
        remove_selinux_module()
        mock_run.assert_not_called()


# Pluggable Transports & Bridges Tests


def test_generate_torrc_with_bridges(tmp_path: Path):
    """generate_torrc writes correct bridge options and ClientTransportPlugins."""
    runtime_dir = tmp_path / "run/tor"
    cache_dir = tmp_path / "lib/cache"
    torrc_path = runtime_dir / "torrc"

    bridges = [
        "obfs4 192.0.2.1:1234 501234567890ABCDEF iat-mode=0",
        "snowflake 192.0.2.2:4321 601234567890ABCDEF",
    ]

    with (
        patch.object(tor_config, "TOR_RUNTIME_DIR", runtime_dir),
        patch.object(tor_config, "TOR_CACHE_DIR", cache_dir),
        patch("ttp.tor_config.resolve_optional") as mock_which,
    ):
        mock_which.side_effect = lambda binary: f"/usr/bin/{binary}"
        generate_torrc("debian-tor", use_bridges=True, bridges=bridges)

        assert torrc_path.exists()
        content = torrc_path.read_text()
        assert "UseBridges 1" in content
        assert "ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy" in content
        assert "ClientTransportPlugin snowflake exec /usr/bin/snowflake-client" in content
        assert "Bridge obfs4 192.0.2.1:1234 501234567890ABCDEF iat-mode=0" in content
        assert "Bridge snowflake 192.0.2.2:4321 601234567890ABCDEF" in content


@patch("ttp.tor_install.resolve_optional", return_value="/usr/bin/obfs4proxy")
def test_ensure_pluggable_transports_already_installed(mock_resolve):
    """ensure_pluggable_transports does nothing when the helper is already present."""
    with patch("subprocess.run") as mock_run:
        tor_install.ensure_pluggable_transports(["obfs4"])
        mock_run.assert_not_called()


@patch("ttp.tor_install.resolve_optional", return_value=None)
def test_ensure_pluggable_transports_missing_raises(mock_resolve):
    """ensure_pluggable_transports exits 1 when the transport binary is missing (No Auto-Install)."""
    with pytest.raises(typer.Exit) as exc_info:
        tor_install.ensure_pluggable_transports(["obfs4"])
    assert exc_info.value.exit_code == 1


def test_ensure_pluggable_transports_unsupported_pt():
    """ensure_pluggable_transports exits with code 1 for unsupported transports under No Auto-Install policy."""
    with pytest.raises(typer.Exit) as exc_info:
        tor_install.ensure_pluggable_transports(["shadow"])
    assert exc_info.value.exit_code == 1


# ---------------------------------------------------------------------------
# Pure string builders — Unit Tests (no filesystem/IO mock needed)
# ---------------------------------------------------------------------------


from ttp.tor_install import _build_service_unit_content, _build_torrc_content  # noqa: E402


def test_build_torrc_content_ipv4_only():
    content = _build_torrc_content(
        tor_user="debian-tor",
        transport_port=9041,
        dns_port=9054,
        use_bridges=False,
        bridges=None,
        ipv6_avail=False,
    )
    # Not in the torrc any more: the unit starts Tor as its account (User=).
    assert "User debian-tor" not in content
    assert "TransPort 9041" in content
    assert "DNSPort 9054" in content
    assert "ClientUseIPv6 0" in content
    assert "[::1]" not in content
    assert "UseBridges" not in content


def test_build_torrc_content_ipv6_enabled():
    content = _build_torrc_content(
        tor_user="debian-tor",
        transport_port=9041,
        dns_port=9054,
        use_bridges=False,
        bridges=None,
        ipv6_avail=True,
    )
    assert "TransPort [::1]:9041" in content
    assert "DNSPort [::1]:9054" in content
    assert "ClientUseIPv6 1" in content


def test_build_torrc_content_block_doh():
    content = _build_torrc_content(
        tor_user="debian-tor",
        transport_port=9041,
        dns_port=9054,
        use_bridges=False,
        bridges=None,
        ipv6_avail=False,
    )
    assert "MapAddress use-application-dns.net 0.0.0.0" in content
    assert "MapAddress dns.google 0.0.0.0" in content


@patch("ttp.tor_config.resolve_optional")
def test_build_torrc_content_with_bridges(mock_resolve):
    mock_resolve.side_effect = lambda b: f"/usr/bin/{b}" if "obfs4" in b or "snowflake" in b else None
    content = _build_torrc_content(
        tor_user="debian-tor",
        transport_port=9041,
        dns_port=9054,
        use_bridges=True,
        bridges=[
            "obfs4 192.0.2.1:1234 FINGERPRINT",
            "snowflake 192.0.2.2:4321 FP2",
        ],
        ipv6_avail=False,
    )
    assert "UseBridges 1" in content
    assert "ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy" in content
    assert "ClientTransportPlugin snowflake exec /usr/bin/snowflake-client" in content
    assert "Bridge obfs4 192.0.2.1:1234 FINGERPRINT" in content
    assert "Bridge snowflake 192.0.2.2:4321 FP2" in content


def test_build_torrc_content_root_user_excludes_user_directive():
    content = _build_torrc_content(
        tor_user="root",
        transport_port=9041,
        dns_port=9054,
        use_bridges=False,
        bridges=None,
        ipv6_avail=False,
    )
    assert "User root" not in content


def test_build_service_unit_content():
    content = _build_service_unit_content(tor_user="debian-tor", tor_bin="/usr/sbin/tor")
    assert "Description=TTP Managed Tor Instance" in content
    assert "ExecStartPre=+/bin/mkdir -p" in content
    assert "ExecStart=/usr/sbin/tor -f" in content
    assert "LimitNOFILE=32768" in content


# ---------------------------------------------------------------------------
# _get_distro_install_command — the no-auto-install policy in practice
#
# TTP never installs packages itself, so this string IS the remediation. A wrong
# package manager here leaves the user with a command that does not work on
# their machine, at the exact moment they cannot proxy their traffic.
# ---------------------------------------------------------------------------


def _only(*present: str):
    """A shutil.which that finds only the named binaries."""
    return lambda name: f"/usr/bin/{name}" if name in present else None


def test_install_command_prefers_apt_get() -> None:
    with patch("shutil.which", side_effect=_only("apt-get")):
        assert _get_distro_install_command("tor", "tor") == "sudo apt install tor"


def test_install_command_accepts_apt_without_apt_get() -> None:
    with patch("shutil.which", side_effect=_only("apt")):
        assert _get_distro_install_command("tor", "tor") == "sudo apt install tor"


def test_install_command_uses_dnf_on_fedora() -> None:
    with patch("shutil.which", side_effect=_only("dnf")):
        assert _get_distro_install_command("obfs4proxy", "obfs4") == "sudo dnf install obfs4"


def test_install_command_uses_pacman_on_arch() -> None:
    with patch("shutil.which", side_effect=_only("pacman")):
        got = _get_distro_install_command("obfs4proxy", "obfs4", pkg_arch="obfs4proxy-git")
        assert got == "sudo pacman -S obfs4proxy-git"


def test_arch_falls_back_to_the_debian_package_name() -> None:
    with patch("shutil.which", side_effect=_only("pacman")):
        assert _get_distro_install_command("tor", "tor") == "sudo pacman -S tor"


def test_install_command_uses_zypper_on_suse() -> None:
    with patch("shutil.which", side_effect=_only("zypper")):
        got = _get_distro_install_command("tor", "tor", pkg_suse="tor-suse")
        assert got == "sudo zypper install tor-suse"


def test_suse_falls_back_to_the_debian_package_name() -> None:
    with patch("shutil.which", side_effect=_only("zypper")):
        assert _get_distro_install_command("tor", "tor") == "sudo zypper install tor"


def test_unknown_distro_offers_both_common_commands() -> None:
    """On a distro we do not recognise, guess nothing and show the two likely forms."""
    with patch("shutil.which", side_effect=_only()):
        got = _get_distro_install_command("tor", "tor")
    assert "apt install tor" in got
    assert "dnf install tor" in got


def test_apt_wins_when_several_managers_are_present() -> None:
    """Containers often carry more than one; the first match must be deterministic."""
    with patch("shutil.which", side_effect=_only("apt-get", "dnf", "pacman")):
        assert _get_distro_install_command("tor", "tor").startswith("sudo apt")


# ---------------------------------------------------------------------------
# ensure_pluggable_transports
# ---------------------------------------------------------------------------


def test_present_transport_binaries_are_accepted() -> None:
    with patch("ttp.tor_install.resolve_optional", return_value="/usr/bin/obfs4proxy"):
        ensure_pluggable_transports(["obfs4"])  # must not raise


def test_transport_names_are_case_insensitive() -> None:
    with patch("ttp.tor_install.resolve_optional", return_value="/usr/bin/obfs4proxy"):
        ensure_pluggable_transports(["OBFS4"])


def test_missing_transport_binary_exits_one_without_installing() -> None:
    """
    Exit code 1, not 0: no session was started, and under `ttp restart` the
    previous one is already gone, so 0 would tell a script the host is protected
    while it is in cleartext. Nothing may be installed - the documented policy.
    """
    with (
        patch("ttp.tor_install.resolve_optional", return_value=None),
        patch("subprocess.run") as run,
        pytest.raises(typer.Exit) as exc,
    ):
        ensure_pluggable_transports(["obfs4"])
    assert exc.value.exit_code == 1
    run.assert_not_called()


def test_unknown_transport_exits_without_touching_the_filesystem() -> None:
    with (
        patch("ttp.tor_install.resolve_optional") as lookup,
        pytest.raises(typer.Exit) as exc,
    ):
        ensure_pluggable_transports(["wireguard"])
    assert exc.value.exit_code == 1
    lookup.assert_not_called()


def test_the_first_missing_transport_stops_the_check() -> None:
    with (
        patch("ttp.tor_install.resolve_optional", return_value=None),
        pytest.raises(typer.Exit),
    ):
        ensure_pluggable_transports(["obfs4", "snowflake"])


def test_the_guidance_names_the_missing_binary_and_the_transport() -> None:
    """A message that does not say what is missing sends the user to a search engine."""
    printed: list[str] = []

    class _Console:
        def print(self, renderable):  # type: ignore[no-untyped-def]
            printed.append(str(getattr(renderable, "renderable", renderable)))

    with (
        patch("ttp.tor_install.resolve_optional", return_value=None),
        patch("shutil.which", side_effect=_only("apt-get")),
        patch("ttp.commands._common.console", _Console()),
        pytest.raises(typer.Exit),
    ):
        ensure_pluggable_transports(["obfs4"])

    blob = " ".join(printed)
    assert "obfs4proxy" in blob
    assert "obfs4" in blob
    assert "apt install" in blob


# ---------------------------------------------------------------------------
# ensure_tor_ready
# ---------------------------------------------------------------------------


def test_ensure_tor_ready_exits_one_when_tor_is_absent() -> None:
    with (
        patch("ttp.tor_install.detect_tor", return_value={"is_installed": False}),
        patch("ttp.tor_install.start_tor_service") as start,
        patch("shutil.which", side_effect=_only("apt-get")),
        pytest.raises(typer.Exit) as exc,
    ):
        ensure_tor_ready()
    assert exc.value.exit_code == 1
    start.assert_not_called()


def test_ensure_tor_ready_starts_the_service_and_returns_the_detection() -> None:
    info = {"is_installed": True, "tor_user": "toranon", "version": "0.4.8.12"}
    with (
        patch("ttp.tor_install.detect_tor", return_value=info),
        patch("ttp.tor_install.start_tor_service") as start,
    ):
        assert ensure_tor_ready(transport_port=9051, dns_port=9053) is info

    assert start.call_args[0][0] == "toranon"
    assert start.call_args.kwargs["transport_port"] == 9051
    assert start.call_args.kwargs["dns_port"] == 9053


def test_ensure_tor_ready_returns_the_verified_confinement_requirement() -> None:
    policy = {"required": True, "profile": "ttp-tor"}
    with (
        patch("ttp.tor_install.detect_tor", return_value={"is_installed": True, "tor_user": "tor"}),
        patch("ttp.tor_install.start_tor_service", return_value=policy),
    ):
        assert ensure_tor_ready()["apparmor"] == policy


def test_new_runtime_parent_is_searchable_with_restrictive_umask(tmp_path, monkeypatch):
    runtime = tmp_path / "run/tor/ttp"
    cache = tmp_path / "cache/tor/ttp"
    cache.parent.mkdir(parents=True)
    monkeypatch.setattr(tor_config, "TOR_RUNTIME_DIR", runtime)
    monkeypatch.setattr(tor_config, "TOR_CACHE_DIR", cache)
    monkeypatch.setattr("ttp.tor_detect.is_ipv6_supported", lambda: False)
    with patch.object(tor_config.os, "fchown"):
        previous = os.umask(0o077)
        try:
            path = generate_torrc("tor")
        finally:
            os.umask(previous)
    assert stat.S_IMODE(runtime.parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(runtime.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_ensure_tor_ready_defaults_the_tor_user() -> None:
    with (
        patch("ttp.tor_install.detect_tor", return_value={"is_installed": True}),
        patch("ttp.tor_install.start_tor_service") as start,
    ):
        ensure_tor_ready()
    assert start.call_args[0][0] == "debian-tor"


def test_bridges_trigger_a_transport_check() -> None:
    with (
        patch("ttp.tor_install.detect_tor", return_value={"is_installed": True}),
        patch("ttp.tor_install.start_tor_service"),
        patch("ttp.tor_install.ensure_pluggable_transports") as ensure_pt,
    ):
        ensure_tor_ready(use_bridges=True, bridges=["obfs4 192.0.2.1:9001 CERT=x"])
    ensure_pt.assert_called_once_with(["obfs4"])


def test_duplicate_transports_are_only_checked_once() -> None:
    with (
        patch("ttp.tor_install.detect_tor", return_value={"is_installed": True}),
        patch("ttp.tor_install.start_tor_service"),
        patch("ttp.tor_install.ensure_pluggable_transports") as ensure_pt,
    ):
        ensure_tor_ready(
            use_bridges=True,
            bridges=["obfs4 192.0.2.1:9001", "obfs4 192.0.2.2:9001", "snowflake 192.0.2.3:1"],
        )
    ensure_pt.assert_called_once_with(["obfs4", "snowflake"])


def test_plain_ip_bridges_need_no_transport() -> None:
    """A vanilla bridge is just an address; requiring obfs4proxy for it would be wrong."""
    with (
        patch("ttp.tor_install.detect_tor", return_value={"is_installed": True}),
        patch("ttp.tor_install.start_tor_service"),
        patch("ttp.tor_install.ensure_pluggable_transports") as ensure_pt,
    ):
        ensure_tor_ready(use_bridges=True, bridges=["192.0.2.1:9001"])
    ensure_pt.assert_not_called()


def test_bridges_without_the_flag_are_ignored() -> None:
    with (
        patch("ttp.tor_install.detect_tor", return_value={"is_installed": True}),
        patch("ttp.tor_install.start_tor_service"),
        patch("ttp.tor_install.ensure_pluggable_transports") as ensure_pt,
    ):
        ensure_tor_ready(use_bridges=False, bridges=["obfs4 192.0.2.1:9001"])
    ensure_pt.assert_not_called()


def test_ensure_tor_ready_forwards_every_tor_option() -> None:
    with (
        patch("ttp.tor_install.detect_tor", return_value={"is_installed": True}),
        patch("ttp.tor_install.start_tor_service") as start,
    ):
        ensure_tor_ready(disable_ipv6=True, use_bridges=False)
    assert start.call_args.kwargs["disable_ipv6"] is True


def test_the_torrc_is_never_briefly_world_readable(tmp_path: Path):
    """
    The file must be root-only from the instant it exists.

    Writing then chmod'ing leaves a window, and a torrc is not innocuous in it:
    with bridges configured it carries the obfs4 certificate, which identifies
    the bridge the user picked. This asserts on the mode the file is *created*
    with, not the mode it ends up with, so restoring the write-then-chmod
    sequence fails here even though the final permissions would look correct.
    """
    runtime_dir = tmp_path / "run/tor"
    cache_dir = tmp_path / "lib/cache"
    runtime_dir.mkdir(parents=True)
    cache_dir.mkdir(parents=True)

    modes_at_creation: list[int] = []
    real_open = os.open

    def recording_open(path, flags, mode=0o777, **kwargs):
        if str(path).endswith("torrc"):
            modes_at_creation.append(mode)
        return real_open(path, flags, mode, **kwargs)

    with (
        patch.object(tor_config, "TOR_RUNTIME_DIR", runtime_dir),
        patch.object(tor_config, "TOR_CACHE_DIR", cache_dir),
        patch("ttp.tor_config.os.open", side_effect=recording_open),
    ):
        generate_torrc("debian-tor", use_bridges=True, bridges=["obfs4 1.2.3.4:443 CERT=secret"])

    assert modes_at_creation == [0o600], "the torrc was created with a permissive mode and narrowed afterwards"
    assert stat.S_IMODE((runtime_dir / "torrc").stat().st_mode) == 0o600
    assert "CERT=secret" in (runtime_dir / "torrc").read_text()


@pytest.mark.parametrize(
    ("uid", "why"),
    [
        pytest.param(0, "root", id="root"),
        pytest.param(1000, "an ordinary login account", id="login-account"),
        pytest.param(1001, "another ordinary login account", id="second-login-account"),
    ],
)
def test_ensure_tor_ready_refuses_a_non_system_tor_account(uid: int, why: str) -> None:
    """Managed Tor must not be run as root or as a login account.

    This account drives root-privileged chowns of Tor's runtime and data
    directories, the torrc ``User`` directive the daemon obeys, and the
    firewall's cleartext exemption. A login account there means detection
    picked the wrong process.
    """
    with (
        patch("ttp.tor_install.detect_tor", return_value={"is_installed": True, "tor_user": "tor"}),
        patch("pwd.getpwnam", return_value=MagicMock(pw_uid=uid, pw_gid=uid)),
        patch("ttp.tor_install.start_tor_service") as start,
        pytest.raises(TorError, match="dedicated system account"),
    ):
        ensure_tor_ready()

    start.assert_not_called()


def test_ensure_tor_ready_refuses_an_account_that_does_not_exist() -> None:
    """A detected name with no passwd entry is a detection failure, not a user."""
    with (
        patch("ttp.tor_install.detect_tor", return_value={"is_installed": True, "tor_user": "_tor"}),
        patch("pwd.getpwnam", side_effect=KeyError("_tor")),
        patch("ttp.tor_install.start_tor_service") as start,
        pytest.raises(TorError, match="does not exist"),
    ):
        ensure_tor_ready()

    start.assert_not_called()


def test_build_torrc_refuses_a_bridge_value_that_spans_lines() -> None:
    """The writer must not rely on the CLI validator having run.

    _build_torrc_content is reached by several callers; a bridge value with a
    newline would silently become extra directives in the configuration of the
    Tor daemon that carries all host traffic.
    """
    with pytest.raises(ValueError, match="line separator"):
        tor_config._build_torrc_content(
            tor_user="debian-tor",
            transport_port=9041,
            dns_port=9054,
            use_bridges=True,
            bridges=["obfs4 192.0.2.10:9001 cert=AAAA\nControlPort 9051"],
            ipv6_avail=False,
        )


def test_managed_tor_refuses_a_system_account_that_is_not_a_tor_account() -> None:
    """A system UID is not enough: the account must be a distribution's Tor account."""
    with pytest.raises(TorError, match="not one of"):
        tor_install._assert_is_tor_system_account("postfix")


# The packages were looked up in each distribution's repositories on 2026-12-28.
# None: no package there installs the program TTP runs. Arch has obfs4proxy only
# in the AUR, where "snowflake-client" is the client of the Snowflake database.
@pytest.mark.parametrize(
    ("manager", "transport", "command"),
    [
        ("apt-get", "obfs4", "sudo apt install obfs4proxy"),
        ("apt-get", "snowflake", "sudo apt install snowflake-client"),
        ("dnf", "obfs4", "sudo dnf install obfs4"),
        ("dnf", "meek_lite", "sudo dnf install obfs4"),
        ("zypper", "obfs4", "sudo zypper install obfs4"),
        ("none", "snowflake", "sudo apt install snowflake-client"),
        ("dnf", "snowflake", None),
        ("zypper", "snowflake", None),
        ("pacman", "obfs4", None),
        ("pacman", "meek_lite", None),
        ("pacman", "snowflake", None),
    ],
)
def test_missing_transport_names_a_package_that_exists(
    manager: str, transport: str, command: str | None, capsys: pytest.CaptureFixture[str]
) -> None:
    with (
        patch("ttp.tor_install.resolve_optional", return_value=None),
        patch("shutil.which", side_effect=_only(manager)),
        pytest.raises(typer.Exit) as exc_info,
    ):
        ensure_pluggable_transports([transport])
    assert exc_info.value.exit_code == 1
    out = " ".join(capsys.readouterr().out.replace("│", " ").split())
    if command is None:
        assert " install " not in out and "pacman -S" not in out
        assert "no package" in out
    else:
        assert command in out
    assert "how-to/bridges" in out


def test_the_torrc_is_given_to_the_tor_account_through_its_descriptor(tmp_path: Path, _chown_without_root):
    """Tor reads it as its own account, and no later chown by name does this."""
    given = []
    _chown_without_root.side_effect = lambda fd, uid, gid: given.append((os.fstat(fd).st_ino, uid, gid))
    torrc = tmp_path / "torrc"
    with patch.object(tor_config.pwd, "getpwnam", return_value=MagicMock(pw_uid=123)):
        tor_config._write_private(torrc, "SocksPort 0\n", "tor")
    assert given == [(torrc.stat().st_ino, 123, -1)]


def test_the_torrc_is_utf8_in_any_locale(tmp_path: Path):
    with patch.object(tor_config.os, "fdopen", wraps=os.fdopen) as opened:
        tor_config._write_private(tmp_path / "torrc", "# \u00e8\n", "no-such-user")
    assert opened.call_args.kwargs["encoding"].lower() == "utf-8"
    assert (tmp_path / "torrc").read_bytes() == b"# \xc3\xa8\n"


def test_the_torrc_opens_nothing_a_child_can_inherit_or_a_link_can_redirect(tmp_path: Path):
    with patch.object(tor_config.os, "open", wraps=os.open) as opened:
        tor_config._write_private(tmp_path / "torrc", "SocksPort 0\n", "no-such-user")
    directory, torrc = (opening.args[1] for opening in opened.call_args_list)
    assert directory == os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    assert torrc == os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


@pytest.mark.parametrize(("with_group", "gid"), [(True, 456), (False, -1)])
@pytest.mark.parametrize("refused", [None, OSError("read-only")])
def test_a_directory_is_given_to_tor_through_its_descriptor(
    tmp_path: Path, _chown_without_root, with_group: bool, gid: int, refused
):
    given = []

    def fchown(fd, uid, group):
        given.append((os.fstat(fd).st_ino, uid, group))
        if refused:
            raise refused

    _chown_without_root.side_effect = fchown
    path = tmp_path / "data"
    path.mkdir(mode=0o755)
    with (
        patch.object(tor_config.pwd, "getpwnam", side_effect={"tor": MagicMock(pw_uid=123)}.__getitem__),
        patch.object(tor_config.grp, "getgrnam", side_effect={"tor": MagicMock(gr_gid=456)}.__getitem__),
        patch.object(tor_config.os, "close", wraps=os.close) as close,
    ):
        tor_config._give_dir_to_tor(path, "tor", with_group=with_group)
    assert given == [(path.stat().st_ino, 123, gid)]
    assert path.stat().st_mode & 0o7777 == 0o700
    assert close.call_count == 1


def test_a_directory_is_not_given_to_an_unknown_account_or_through_a_link(tmp_path: Path, _chown_without_root):
    with patch.object(tor_config.pwd, "getpwnam", side_effect=KeyError("no-such-user")):
        tor_config._give_dir_to_tor(tmp_path / "new", "no-such-user", with_group=True)
    assert (tmp_path / "new").stat().st_mode & 0o7777 == 0o700
    target = tmp_path / "target"
    target.mkdir()
    target.chmod(0o755)
    (tmp_path / "link").symlink_to(target)
    with pytest.raises(OSError):
        tor_config._give_dir_to_tor(tmp_path / "link", "root", with_group=False)
    assert target.stat().st_mode & 0o7777 == 0o755
    assert _chown_without_root.call_args_list == []
