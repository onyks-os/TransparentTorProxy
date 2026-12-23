# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Tests for SELinux "Install Once, Run Fast" strategy.

These tests verify OS family detection, SELinux state detection, and
the installation/removal logic for the custom policy module.
"""

from __future__ import annotations

import logging
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from tests.conftest import stub_path
from ttp.exceptions import TorError
from ttp.paths import resolve
from ttp.selinux import TOR_BINDABLE_PORT_TYPES, check_port_labels, port_label
from ttp.tor_detect import (
    is_fedora_family,
    is_selinux_enforcing,
    is_selinux_module_installed,
)
from ttp.tor_install import (
    remove_selinux_module,
    setup_selinux_if_needed,
)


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
                    side_effect=((lambda binary: None) if value is None else (lambda binary: stub_path(binary))),
                )
            )
        except AttributeError:
            pass
    return stack


# -- OS Family Detection ----------------------------------------------


def test_is_fedora_family_true_fedora():
    """Returns True if /etc/os-release contains 'fedora'."""
    content = 'ID=fedora\nNAME="Fedora Linux"'
    with patch.object(Path, "exists", return_value=True), patch.object(Path, "read_text", return_value=content):
        assert is_fedora_family() is True


def test_is_fedora_family_true_rhel():
    """Returns True if /etc/os-release contains 'rhel'."""
    content = 'ID="rhel"\nID_LIKE="fedora"'
    with patch.object(Path, "exists", return_value=True), patch.object(Path, "read_text", return_value=content):
        assert is_fedora_family() is True


def test_is_fedora_family_false_debian():
    """Returns False if /etc/os-release contains 'debian'."""
    content = 'ID=debian\nNAME="Debian GNU/Linux"'
    with patch.object(Path, "exists", return_value=True), patch.object(Path, "read_text", return_value=content):
        assert is_fedora_family() is False


def test_is_fedora_family_fallback_to_redhat_release():
    """Returns True if /etc/os-release is missing but /etc/redhat-release exists."""
    with patch.object(Path, "exists") as mock_exists:
        # First call for /etc/os-release (False), second for /etc/redhat-release (True)
        mock_exists.side_effect = [False, True]
        assert is_fedora_family() is True


# -- SELinux State Detection ------------------------------------------


def test_is_selinux_enforcing_true():
    """Returns True if getenforce output is 'Enforcing'."""
    with _stub_lookup("/usr/bin/getenforce"):
        with patch("ttp.tor_detect.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="Enforcing\n", returncode=0)
            assert is_selinux_enforcing() is True


def test_is_selinux_enforcing_false():
    """Returns False if getenforce output is 'Permissive'."""
    with _stub_lookup("/usr/bin/getenforce"):
        with patch("ttp.tor_detect.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="Permissive\n", returncode=0)
            assert is_selinux_enforcing() is False


def test_is_selinux_enforcing_no_command():
    """Returns False if getenforce is not installed."""
    with _stub_lookup(None):
        assert is_selinux_enforcing() is False


# -- SELinux Module Management ----------------------------------------


def test_is_selinux_module_installed_true():
    """Returns True if semodule -l lists the policy."""
    with _stub_lookup("/usr/bin/semodule"):
        with patch("ttp.tor_detect.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="ttp_tor_policy  1.2\nother_mod\n", returncode=0)
            assert is_selinux_module_installed() is True


def test_is_selinux_module_installed_false():
    """Returns False if semodule -l does not list the policy."""
    with _stub_lookup("/usr/bin/semodule"):
        with patch("ttp.tor_detect.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="other_mod\n", returncode=0)
            assert is_selinux_module_installed() is False


def test_setup_selinux_if_needed_skips_on_debian():
    """Does nothing if not on Fedora family."""
    with patch("ttp.tor_detect.is_fedora_family", return_value=False):
        with patch("ttp.tor_detect.subprocess.run") as mock_run:
            setup_selinux_if_needed()
            mock_run.assert_not_called()


def test_setup_selinux_if_needed_installs_when_missing():
    """Calls checkmodule, semodule_package, and semodule -i if on Fedora/Enforcing and module is missing."""
    with (
        patch("ttp.tor_detect.is_fedora_family", return_value=True),
        patch("ttp.tor_detect.is_selinux_enforcing", return_value=True),
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=False),
        patch.object(Path, "exists", return_value=True),
        _stub_lookup("/usr/bin/cmd"),
        patch("ttp.selinux.tempfile.TemporaryDirectory") as mock_tempdir,
        patch("ttp.tor_detect.subprocess.run") as mock_run,
    ):
        mock_tempdir.return_value.__enter__.return_value = "/tmp/fake"
        setup_selinux_if_needed()

        # Verify 3 subprocess calls were made: checkmodule, semodule_package, semodule -i
        assert mock_run.call_count == 3
        args1, _ = mock_run.call_args_list[0]
        assert args1[0][0] == resolve("checkmodule")
        args2, _ = mock_run.call_args_list[1]
        assert args2[0][0] == resolve("semodule_package")
        args3, _ = mock_run.call_args_list[2]
        assert args3[0][0] == resolve("semodule")
        assert args3[0][1] == "-i"


def test_setup_selinux_if_needed_skips_when_the_policy_is_current():
    """Nothing to do when the loaded policy is the revision this build ships."""
    with (
        patch("ttp.tor_detect.is_fedora_family", return_value=True),
        patch("ttp.tor_detect.is_selinux_enforcing", return_value=True),
        patch("ttp.selinux.is_policy_module_current", return_value=True),
        patch("ttp.tor_detect.subprocess.run") as mock_run,
    ):
        setup_selinux_if_needed()
        mock_run.assert_not_called()


def test_setup_selinux_if_needed_reinstalls_when_the_loaded_policy_is_stale():
    """Presence alone is not enough: an older module must be upgraded.

    This is the case issue #50 left unreachable. The gate asked `semodule -l`
    for a version it no longer prints, so it answered "not installed" for every
    host - right outcome, wrong reason, and it meant a recompile on every
    single start rather than only on an upgrade.
    """
    with (
        patch("ttp.tor_detect.is_fedora_family", return_value=True),
        patch("ttp.tor_detect.is_selinux_enforcing", return_value=True),
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=True),
        patch("ttp.selinux.recorded_policy_version", return_value="1.1"),
        patch.object(Path, "exists", return_value=True),
        _stub_lookup("/usr/bin/cmd"),
        patch("ttp.selinux.tempfile.TemporaryDirectory") as mock_tempdir,
        patch("ttp.selinux.record_policy_version"),
        patch("ttp.selinux.subprocess.run") as mock_run,
    ):
        mock_tempdir.return_value.__enter__.return_value = "/tmp/fake"
        setup_selinux_if_needed()

    assert mock_run.call_count == 3


def test_remove_selinux_module_calls_semodule_r():
    """Calls semodule -r if the module is installed.

    Both the binary lookup and subprocess must be patched on ttp.selinux, the
    module that actually calls them. Patching Path.exists here used to work only
    because the production code hardcoded /usr/sbin/semodule.
    """
    with (
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=True),
        _stub_lookup("/usr/sbin/semodule"),
        patch("ttp.selinux.subprocess.run") as mock_run,
    ):
        remove_selinux_module()
        mock_run.assert_any_call([resolve("semodule"), "-r", "ttp_tor_policy"], check=True)


# ---------------------------------------------------------------------------
# Port labels: checked, never changed (#349)
# ---------------------------------------------------------------------------
#
# TTP used to relabel its TransPort and DNSPort to tor_port_t with
# `semanage port -a/-m` and delete the label on stop: a change to the policy
# store that outlives the session, and one that destroyed a label the port had
# before. The policy module already lets Tor bind unreserved ports, so TTP now
# only reads the labels and refuses a port Tor could not bind.

LISTING = """SELinux Port Type              Proto    Port Number

http_port_t                    tcp      80, 81, 443, 488, 8008, 8009, 8443, 9000
tor_port_t                     tcp      6969, 9001, 9030, 9050, 9051, 9150
dns_port_t                     udp      53, 853
unreserved_port_t              tcp      61000-65535, 1024-32767
unreserved_port_t              udp      61000-65535, 1024-32767
"""


@pytest.mark.parametrize(
    ("port", "proto", "label"),
    [
        (9041, "tcp", "unreserved_port_t"),  # only the wide range covers it
        (9054, "udp", "unreserved_port_t"),
        (9000, "tcp", "http_port_t"),  # the narrowest range wins
        (9050, "tcp", "tor_port_t"),
        (9050, "udp", "unreserved_port_t"),  # tor_port_t is listed for tcp only
        (40000, "tcp", None),  # between the unreserved ranges
    ],
)
def test_port_label_takes_the_narrowest_matching_range(port, proto, label):
    assert port_label(LISTING, port, proto) == label


def _check(listing, transport_port=9041, dns_port=9054):
    with (
        patch("ttp.selinux.resolve_optional", return_value="/usr/sbin/semanage"),
        patch("ttp.selinux.subprocess.run", return_value=MagicMock(stdout=listing)) as run,
    ):
        check_port_labels(transport_port, dns_port)
    return run


def test_default_ports_pass_and_only_the_listing_is_read():
    run = _check(LISTING)
    run.assert_called_once()
    assert run.call_args.args[0] == ["/usr/sbin/semanage", "port", "-l"]


def test_a_port_the_administrator_labelled_tor_port_t_passes():
    _check(LISTING, transport_port=9050)


@pytest.mark.parametrize(
    ("transport_port", "dns_port", "message"),
    [
        (9000, 9054, r"9000/tcp is labelled http_port_t.*--transport-port"),
        (9041, 53, r"53/udp is labelled dns_port_t.*--dns-port"),
    ],
)
def test_a_foreign_label_refuses_and_names_port_label_and_option(transport_port, dns_port, message):
    with pytest.raises(TorError, match=message):
        _check(LISTING, transport_port, dns_port)


def test_no_semanage_means_no_check():
    with (
        patch("ttp.selinux.resolve_optional", return_value=None),
        patch("ttp.selinux.subprocess.run") as run,
    ):
        check_port_labels(9000, 53)
    run.assert_not_called()


def test_an_unreadable_listing_is_logged_not_fatal(caplog):
    with (
        patch("ttp.selinux.resolve_optional", return_value="/usr/sbin/semanage"),
        patch("ttp.selinux.subprocess.run", side_effect=subprocess.CalledProcessError(1, "semanage")),
    ):
        check_port_labels(9041, 9054)
    assert "Cannot read SELinux port labels" in caplog.text


def test_ttp_never_writes_a_port_label():
    """No code path in ttp/ runs `semanage port -a`, `-m` or `-d` (#349)."""
    import ttp

    root = Path(ttp.__file__).parent
    offenders = [
        str(path.relative_to(root))
        for path in root.rglob("*.py")
        if any(flag in path.read_text() for flag in ('"port", "-a"', '"port", "-m"', '"port", "-d"', '"port", action'))
    ]
    assert offenders == []


def test_bindable_types_match_the_policy_module():
    """Every label the check accepts has a TCP and a UDP bind grant in the module."""
    import importlib.resources

    content = importlib.resources.files("ttp.resources.selinux").joinpath("ttp_tor_policy.te").read_text()
    rules = {" ".join(line.split()) for line in content.splitlines()}
    for port_type in sorted(TOR_BINDABLE_PORT_TYPES):
        for proto in ("tcp", "udp"):
            assert f"allow tor_t {port_type}:{proto}_socket name_bind;" in rules


# ---------------------------------------------------------------------------
# Policy module install and removal: every failure degrades
# ---------------------------------------------------------------------------


def test_setup_selinux_skips_when_the_policy_source_is_missing(caplog):
    """A packaging fault must be reported, not crash `ttp start`.

    The `.te` file ships inside the wheel, so its absence means a broken
    install. Tor will then fail to bind its ports on an enforcing host, and the
    warning here is the only thing connecting that to the real cause.
    """
    with (
        patch("ttp.tor_detect.is_fedora_family", return_value=True),
        patch("ttp.tor_detect.is_selinux_enforcing", return_value=True),
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=False),
        patch.object(Path, "exists", return_value=False),
        patch("ttp.selinux.subprocess.run") as mock_run,
        caplog.at_level(logging.WARNING, logger="ttp"),
    ):
        setup_selinux_if_needed()

    assert mock_run.call_count == 0
    assert "SELinux policy source missing" in caplog.text


def test_setup_selinux_skips_when_the_policy_toolchain_is_absent(caplog):
    """checkpolicy/policycoreutils missing is a supported configuration.

    An enforcing host without the compiler is not TTP's problem to solve, but
    it is TTP's job to say so and carry on rather than abort the session.
    """
    with (
        patch("ttp.tor_detect.is_fedora_family", return_value=True),
        patch("ttp.tor_detect.is_selinux_enforcing", return_value=True),
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=False),
        patch.object(Path, "exists", return_value=True),
        patch("ttp.selinux.resolve_optional", return_value=None),
        patch("ttp.selinux.subprocess.run") as mock_run,
        caplog.at_level(logging.WARNING, logger="ttp"),
    ):
        setup_selinux_if_needed()

    assert mock_run.call_count == 0
    assert "Cannot compile SELinux policy" in caplog.text


def test_setup_selinux_warns_but_does_not_raise_when_compilation_fails(caplog):
    """A failed compile leaves Tor unable to bind, and must say so without raising.

    This runs inside `setup_managed_tor`, before any firewall rule exists.
    Raising would abort `start` on the one path that leaves the host in plain
    cleartext - trading a session that might still work for a definite
    non-session, over a policy module.
    """
    with (
        patch("ttp.tor_detect.is_fedora_family", return_value=True),
        patch("ttp.tor_detect.is_selinux_enforcing", return_value=True),
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=False),
        patch.object(Path, "exists", return_value=True),
        _stub_lookup("/usr/bin/cmd"),
        patch(
            "ttp.selinux.subprocess.run",
            side_effect=subprocess.CalledProcessError(1, "checkmodule", stderr=b"syntax error"),
        ),
        caplog.at_level(logging.WARNING, logger="ttp"),
    ):
        setup_selinux_if_needed()  # must not raise

    assert "SELinux policy installation failed" in caplog.text


def test_remove_selinux_module_is_a_no_op_without_semodule():
    """Uninstall on a non-SELinux host must not look for a module to remove."""
    with (
        patch("ttp.selinux.resolve_optional", return_value=None),
        patch("ttp.tor_detect.is_selinux_module_installed") as mock_installed,
        patch("ttp.selinux.subprocess.run") as mock_run,
    ):
        remove_selinux_module()

    assert mock_run.call_count == 0
    # The cheap check comes first: no semodule, so never ask whether it is loaded.
    assert mock_installed.call_count == 0


def test_remove_selinux_module_warns_but_does_not_raise_on_failure(caplog):
    """`ttp uninstall` must finish removing everything else.

    A leftover policy module is inert - it labels ports Tor is no longer using.
    An exception here would stop the uninstall partway through, which leaves
    things that are not inert.
    """
    with (
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=True),
        patch("ttp.selinux.resolve_optional", return_value="/usr/sbin/semodule"),
        patch(
            "ttp.selinux.subprocess.run",
            side_effect=subprocess.CalledProcessError(1, "semodule", stderr=b"module not found"),
        ),
        caplog.at_level(logging.WARNING, logger="ttp"),
    ):
        remove_selinux_module()  # must not raise

    assert "Failed to remove SELinux policy module" in caplog.text


# ---------------------------------------------------------------------------
# Which policy is installed, and is it the one we ship
# ---------------------------------------------------------------------------
#
# See issue #50. The module's identity used to be checked with
# `re.search(r"ttp_tor_policy\s+1\.2\b", semodule_l_output)`, but modern
# policycoreutils dropped the version column from `semodule -l` years ago: on
# Fedora 44 the command prints the bare name. The regex therefore never
# matched, and three consequences followed from the same line:
#
#   * `setup_selinux_if_needed` recompiled and reinstalled the module on every
#     single `ttp start`;
#   * `remove_selinux_module` returned early every time, so `ttp uninstall`
#     never removed the policy it had installed;
#   * `ttp diagnose` reported `selinux_module: false` on hosts carrying it.
#
# Presence and currency are two different questions, and `semodule` can only
# answer the first. TTP records the version it installed in its own persistent
# state and compares that against the version declared in the shipped policy
# source.

#: Captured from `semodule -l` on Fedora 44 (policycoreutils-3.11-2.fc44),
#: abridged. No version column - that is the whole point of this fixture.
REAL_SEMODULE_L = "sudo\nsystemd\nthumb\ntor\nttp_tor_policy\nudev\nunconfined\n"


def test_module_presence_is_detected_in_output_that_carries_no_version():
    """The bare name is what `semodule -l` prints on a current system."""
    with _stub_lookup("/usr/sbin/semodule"):
        with patch("ttp.system_info.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout=REAL_SEMODULE_L, returncode=0)
            assert is_selinux_module_installed() is True


def test_module_presence_is_detected_in_list_modules_full_output():
    """`semodule --list-modules=full` prints `priority name language`."""
    with _stub_lookup("/usr/sbin/semodule"):
        with patch("ttp.system_info.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="400 tor pp\n400 ttp_tor_policy pp\n", returncode=0)
            assert is_selinux_module_installed() is True


def test_a_module_whose_name_merely_contains_ours_is_not_ours():
    """Substring matching would make an unrelated module read as TTP's."""
    with _stub_lookup("/usr/sbin/semodule"):
        with patch("ttp.system_info.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="ttp_tor_policy_local\nunconfined\n", returncode=0)
            assert is_selinux_module_installed() is False


def test_the_shipped_version_is_read_from_the_policy_source():
    """The `.te` file is the single place the policy revision is declared."""
    from ttp.selinux import shipped_policy_version

    assert shipped_policy_version() == "1.3"


def test_a_host_carrying_the_version_we_ship_is_current():
    from ttp import selinux

    with (
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=True),
        patch("ttp.selinux.recorded_policy_version", return_value="1.2"),
        patch("ttp.selinux.shipped_policy_version", return_value="1.2"),
    ):
        assert selinux.is_policy_module_current() is True


def test_a_host_carrying_an_older_version_is_not_current():
    """The case the dead regex was meant to catch and never did."""
    from ttp import selinux

    with (
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=True),
        patch("ttp.selinux.recorded_policy_version", return_value="1.1"),
        patch("ttp.selinux.shipped_policy_version", return_value="1.2"),
    ):
        assert selinux.is_policy_module_current() is False


def test_a_module_removed_behind_our_back_is_not_current():
    """The stamp records what TTP installed, not what the kernel still holds.

    An administrator running `semodule -r ttp_tor_policy` leaves the stamp
    behind. Trusting it alone would skip the reinstall and leave Tor unable to
    bind its DNSPort.
    """
    from ttp import selinux

    with (
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=False),
        patch("ttp.selinux.recorded_policy_version", return_value="1.2"),
        patch("ttp.selinux.shipped_policy_version", return_value="1.2"),
    ):
        assert selinux.is_policy_module_current() is False


def test_an_unstamped_host_is_not_current():
    """No record means TTP cannot claim the loaded module is the one it ships."""
    from ttp import selinux

    with (
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=True),
        patch("ttp.selinux.recorded_policy_version", return_value=None),
        patch("ttp.selinux.shipped_policy_version", return_value="1.2"),
    ):
        assert selinux.is_policy_module_current() is False


def test_the_recorded_version_round_trips_through_the_stamp(tmp_path):
    from ttp import selinux

    stamp = tmp_path / "selinux-policy-version"
    with patch.object(selinux, "POLICY_VERSION_STAMP", stamp):
        assert selinux.recorded_policy_version() is None
        selinux.record_policy_version("1.2")
        assert selinux.recorded_policy_version() == "1.2"
        selinux.forget_policy_version()
        assert selinux.recorded_policy_version() is None


def test_an_unreadable_stamp_reads_as_no_record(tmp_path):
    """Failing towards a reinstall is the safe direction: worst case is a
    recompile, where the other direction is a host whose Tor cannot bind."""
    from ttp import selinux

    stamp = tmp_path / "selinux-policy-version"
    stamp.write_text("1.2\n", encoding="utf-8")
    with (
        patch.object(selinux, "POLICY_VERSION_STAMP", stamp),
        patch.object(Path, "read_text", side_effect=OSError("EACCES")),
    ):
        assert selinux.recorded_policy_version() is None


def test_installing_the_module_records_the_version_it_installed(tmp_path):
    from ttp import selinux

    stamp = tmp_path / "selinux-policy-version"
    with (
        patch("ttp.tor_detect.is_fedora_family", return_value=True),
        patch("ttp.tor_detect.is_selinux_enforcing", return_value=True),
        patch("ttp.selinux.is_policy_module_current", return_value=False),
        patch.object(Path, "exists", return_value=True),
        _stub_lookup("/usr/bin/cmd"),
        patch("ttp.selinux.tempfile.TemporaryDirectory") as mock_tempdir,
        patch("ttp.selinux.subprocess.run"),
        patch.object(selinux, "POLICY_VERSION_STAMP", stamp),
    ):
        mock_tempdir.return_value.__enter__.return_value = str(tmp_path / "build")
        selinux.setup_selinux_if_needed()

    assert stamp.read_text(encoding="utf-8").strip() == selinux.shipped_policy_version()


def test_a_failed_install_records_nothing(tmp_path):
    """A stamp written after a failed `semodule -i` would suppress the retry."""
    from ttp import selinux

    stamp = tmp_path / "selinux-policy-version"
    with (
        patch("ttp.tor_detect.is_fedora_family", return_value=True),
        patch("ttp.tor_detect.is_selinux_enforcing", return_value=True),
        patch("ttp.selinux.is_policy_module_current", return_value=False),
        patch.object(Path, "exists", return_value=True),
        _stub_lookup("/usr/bin/cmd"),
        patch("ttp.selinux.tempfile.TemporaryDirectory") as mock_tempdir,
        patch("ttp.selinux.subprocess.run", side_effect=subprocess.CalledProcessError(1, "semodule")),
        patch.object(selinux, "POLICY_VERSION_STAMP", stamp),
    ):
        mock_tempdir.return_value.__enter__.return_value = str(tmp_path / "build")
        selinux.setup_selinux_if_needed()

    assert not stamp.exists()


def test_removing_the_module_clears_the_stamp(tmp_path):
    """A stamp surviving the removal would claim a policy that is gone."""
    from ttp import selinux

    stamp = tmp_path / "selinux-policy-version"
    stamp.write_text("1.2\n", encoding="utf-8")
    with (
        patch("ttp.tor_detect.is_selinux_module_installed", return_value=True),
        _stub_lookup("/usr/sbin/semodule"),
        patch("ttp.selinux.subprocess.run"),
        patch.object(selinux, "POLICY_VERSION_STAMP", stamp),
    ):
        selinux.remove_selinux_module()

    assert not stamp.exists()


def test_a_build_whose_policy_source_is_unreadable_is_never_current():
    """Without the `.te` there is nothing to compare a stamp against.

    A package that ships the code but not the policy data - a `pip install`
    without package data, a truncated build - must not let a leftover stamp
    assert that the loaded policy is the right one.
    """
    from ttp import selinux

    with patch("ttp.selinux._policy_source", return_value=None):
        assert selinux.shipped_policy_version() is None
        with (
            patch("ttp.tor_detect.is_selinux_module_installed", return_value=True),
            patch("ttp.selinux.recorded_policy_version", return_value="1.2"),
        ):
            assert selinux.is_policy_module_current() is False


def test_an_unreadable_policy_file_reads_as_no_source():
    from ttp import selinux

    traversable = MagicMock()
    traversable.read_text.side_effect = OSError("EACCES")
    with patch("ttp.selinux.importlib.resources.files") as files:
        files.return_value.joinpath.return_value = traversable
        assert selinux._policy_source() is None


def test_writing_the_stamp_never_reaches_for_the_default_directory(tmp_path):
    """The writer must create the parent of the path it is about to write.

    It used to create the module-level `/var/lib/ttp` instead. Every test here
    patches `POLICY_VERSION_STAMP` to a tmp path, so the mkdir was aimed
    somewhere the test never looked: on a developer machine where
    `/var/lib/ttp` already exists it succeeded and the write landed, and the
    suite was green. On a CI runner without that directory the mkdir raised
    `EACCES`, the best-effort `except OSError` swallowed it, and no stamp was
    ever written - which is exactly the failure the tests were meant to catch.

    `PERSISTENT_DIR` is patched here to a path that cannot be created, so any
    code reaching for it again fails loudly instead of depending on the host.
    """
    from ttp import selinux

    stamp = tmp_path / "state" / "selinux-policy-version"
    with (
        patch.object(selinux, "POLICY_VERSION_STAMP", stamp),
        patch.object(selinux, "PERSISTENT_DIR", Path("/proc/ttp-must-not-be-touched")),
    ):
        selinux.record_policy_version("1.2")

    assert stamp.read_text(encoding="utf-8").strip() == "1.2"


def test_start_refuses_a_foreign_label_in_the_port_preflight():
    """The check runs in validate_ports, before TTP changes anything on the host."""
    import typer

    from ttp.commands import _preflight
    from ttp.commands import start as start_mod

    with (
        patch.object(start_mod, "_is_port_in_use", return_value=False),
        patch("ttp.selinux.resolve_optional", return_value="/usr/sbin/semanage"),
        patch("ttp.selinux.subprocess.run", return_value=MagicMock(stdout=LISTING)),
        patch.object(_preflight, "_print_error") as error,
        pytest.raises(typer.Exit) as exit_info,
    ):
        _preflight.validate_ports(9000, 9054, external_daemon=False)
    assert exit_info.value.exit_code == 1
    assert error.call_args.args[0] == "SELinux Port Label"
    assert "http_port_t" in error.call_args.args[1]
