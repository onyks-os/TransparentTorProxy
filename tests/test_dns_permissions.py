# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Reproduce the unreadable DNS artifacts with the administrator's real umask."""

import os
import stat
from unittest.mock import patch

import pytest

from ttp import dns, dns_resolved


@pytest.mark.parametrize("mask", [0o027, 0o077])
@pytest.mark.parametrize("existing", [False, True])
def test_overlay_inode_is_public_but_runtime_state_stays_private(tmp_path, monkeypatch, mask, existing):
    runtime = tmp_path / "ttp"
    runtime.mkdir(mode=0o750)
    lock = runtime / "ttp.lock"
    lock.write_text("private session data")
    lock.chmod(0o640)
    resolver = runtime / "resolv.conf"
    target = tmp_path / "system-resolv.conf"
    target.write_text("original resolver\n")
    if existing:
        resolver.touch(mode=0o600)
    monkeypatch.setattr(dns, "RUNTIME_RESOLV", resolver)
    monkeypatch.setattr(dns, "RESOLV_CONF", target)

    def mount(cmd, **kwargs):
        assert cmd[1] == "--bind"
        assert stat.S_IMODE(resolver.stat().st_mode) == 0o644
        assert "nameserver 127.0.0.1" in resolver.read_text()

    old_mask = os.umask(mask)
    try:
        with (
            patch.object(dns_resolved, "apply_resolved", return_value=False),
            patch.object(dns.subprocess, "run", side_effect=mount),
        ):
            dns.apply_dns()
        assert os.umask(mask) == mask  # Runtime must not change the process-wide mask.
    finally:
        os.umask(old_mask)
    assert stat.S_IMODE(runtime.stat().st_mode) == 0o750
    assert stat.S_IMODE(lock.stat().st_mode) == 0o640
    assert target.read_text() == "original resolver\n"


@pytest.mark.parametrize("mask", [0o027, 0o077])
@pytest.mark.parametrize("existing", [False, True])
def test_resolved_dropin_is_readable_and_removal_restores_configuration(tmp_path, monkeypatch, mask, existing):
    directory = tmp_path / "resolved.conf.d"
    dropin = directory / "ttp.conf"
    persistent = tmp_path / "resolved.conf"
    original = "[Resolve]\nDNSSEC=yes\nDNS=9.9.9.9\n"
    persistent.write_text(original)
    if existing:
        directory.mkdir()
        directory.chmod(0o755)
        dropin.touch(mode=0o600)
    monkeypatch.setattr(dns_resolved, "RESOLVED_CONF_DIR", directory)
    monkeypatch.setattr(dns_resolved, "RESOLVED_CONF_FILE", dropin)
    restarts = []

    def run(cmd, **kwargs):
        if "restart" in cmd:
            restarts.append(dropin.read_text() if dropin.exists() else None)
            if dropin.exists():
                assert stat.S_IMODE(directory.stat().st_mode) == 0o755
                assert stat.S_IMODE(dropin.stat().st_mode) == 0o644

    old_mask = os.umask(mask)
    try:
        with (
            patch.object(dns_resolved, "is_resolved_active", return_value=True),
            patch.object(dns_resolved.subprocess, "run", side_effect=run),
        ):
            assert dns_resolved.apply_resolved(9054)
            dns_resolved.restore_resolved()
        assert os.umask(mask) == mask
    finally:
        os.umask(old_mask)
    assert "DNSSEC=no\n" in restarts[0]
    assert restarts[1] is None
    assert not dropin.exists()
    assert not directory.exists()  # empty once TTP's drop-in is gone
    assert persistent.read_text() == original


def _resolved_dirs(tmp_path, monkeypatch):
    directory = tmp_path / "resolved.conf.d"
    monkeypatch.setattr(dns_resolved, "RESOLVED_CONF_DIR", directory)
    monkeypatch.setattr(dns_resolved, "RESOLVED_CONF_FILE", directory / "ttp.conf")
    return directory


def _apply_and_restore():
    with (
        patch.object(dns_resolved, "is_resolved_active", return_value=True),
        patch.object(dns_resolved.subprocess, "run"),
    ):
        assert dns_resolved.apply_resolved(9054)
        dns_resolved.restore_resolved()


@pytest.mark.parametrize("mode", [0o755, 0o775, 0o705])
def test_an_existing_directory_keeps_its_mode_and_its_other_dropins(tmp_path, monkeypatch, mode):
    """#346: TTP used to chmod an existing directory to 0755 and never put it back."""
    directory = _resolved_dirs(tmp_path, monkeypatch)
    directory.mkdir()
    directory.chmod(mode)
    other = directory / "vpn.conf"
    other.write_text("[Resolve]\nDNS=192.0.2.53\n")
    _apply_and_restore()
    assert stat.S_IMODE(directory.stat().st_mode) == mode
    assert other.read_text() == "[Resolve]\nDNS=192.0.2.53\n"
    assert sorted(p.name for p in directory.iterdir()) == ["vpn.conf"]


def test_an_existing_directory_resolved_cannot_read_refuses_before_changing_anything(tmp_path, monkeypatch):
    directory = _resolved_dirs(tmp_path, monkeypatch)
    directory.mkdir()
    directory.chmod(0o700)
    with (
        patch.object(dns_resolved, "is_resolved_active", return_value=True),
        patch.object(dns_resolved.subprocess, "run") as run,
        pytest.raises(dns_resolved.DNSError, match=r"chmod 0755"),
    ):
        dns_resolved.apply_resolved(9054)
    run.assert_not_called()  # resolved was not restarted
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert list(directory.iterdir()) == []


@pytest.mark.parametrize(
    ("mode", "owner", "group", "readable"),
    [
        (0o700, True, False, True),  # owned by resolved's user
        (0o770, False, True, True),  # resolved's group
        (0o750, False, True, True),
        (0o700, False, True, False),  # group without access
        (0o750, False, False, False),  # neither: only "other" counts
        (0o701, False, False, False),  # execute without list is not enough
    ],
)
def test_resolved_readability_follows_owner_group_and_other_bits(tmp_path, mode, owner, group, readable):
    account = type("Account", (), {"pw_uid": 4242, "pw_gid": 4343})()
    info = os.stat_result((stat.S_IFDIR | mode, 0, 0, 2, 4242 if owner else 0, 4343 if group else 0, 0, 0, 0, 0))
    with patch("pwd.getpwnam", return_value=account):
        assert dns_resolved._resolved_can_read(info) is readable


def test_without_the_resolved_account_only_other_bits_count():
    info = os.stat_result((stat.S_IFDIR | 0o750, 0, 0, 2, 0, 0, 0, 0, 0, 0))
    with patch("pwd.getpwnam", side_effect=KeyError("systemd-resolve")):
        assert dns_resolved._resolved_can_read(info) is False
    info = os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 2, 0, 0, 0, 0, 0, 0))
    with patch("pwd.getpwnam", side_effect=KeyError("systemd-resolve")):
        assert dns_resolved._resolved_can_read(info) is True
