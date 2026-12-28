# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""A guest agent that answers cannot mask failed guest provisioning."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("nse", minversion="3.5.0")

from nse import vm

from scripts.vm import machine

UNIT_FAILURE = "Failed due to systemd unit failure"


class Guest:
    """Answers the commands wait_ready() sends, with the given cloud-init replies."""

    def __init__(self, replies: list[tuple[int, str]], report: str = "{") -> None:
        self.replies, self.report = replies, report

    def wait_for_agent(self, timeout: float) -> None:
        pass

    def wait_until_succeeds(self, command: str, timeout: float = 900) -> str:
        return ""

    def execute(self, command: str, timeout: float = 900) -> tuple[int, str]:
        if "cloud-init status --wait" in command:
            return self.replies.pop(0)
        if "--format json" in command:
            return 2, self.report
        return 0, "guest-diagnostics\n"


def ready(guest: Guest, work: Path, monkeypatch: pytest.MonkeyPatch) -> bool:
    monkeypatch.setattr(machine.time, "sleep", lambda _seconds: None)
    try:
        machine.wait_ready(guest, work)  # type: ignore[arg-type]
    except vm.MachineError:
        return False
    return True


@pytest.mark.parametrize("status", [0, 1, 124])
def test_cloud_init_must_complete_successfully(tmp_path, monkeypatch, status):
    assert ready(Guest([(status, "provisioning-evidence\n")]), tmp_path, monkeypatch) is (status == 0)
    evidence = (tmp_path / "cloud-init.txt").read_text()
    assert "provisioning-evidence" in evidence
    assert ("guest-diagnostics" in evidence) is (status != 0)


@pytest.mark.parametrize("case", ["hostname", "package", "fatal", "unfinished", "malformed"])
def test_only_completed_hostname_warning_can_be_accepted(tmp_path, monkeypatch, case):
    value = {"status": "done", "errors": [], "recoverable_errors": {"WARNING": ["Failed to set the hostname to test"]}}
    if case == "package":
        value["recoverable_errors"]["WARNING"].append("Failed to install packages")
    elif case == "fatal":
        value["errors"] = ["fatal"]
    elif case == "unfinished":
        value["status"] = "running"
    report = "{" if case == "malformed" else json.dumps(value)
    assert ready(Guest([(2, "warning\n")], report), tmp_path, monkeypatch) is (case == "hostname")


@pytest.mark.parametrize(
    ("replies", "expected"),
    [
        ([(1, UNIT_FAILURE), (0, "status: done")], True),
        ([(1, UNIT_FAILURE)] * 4, False),
        ([(1, UNIT_FAILURE), (1, "status: error")], False),
        ([(1, "some other error")], False),
    ],
)
def test_a_running_cloud_init_systemd_failure_is_asked_again(tmp_path, monkeypatch, replies, expected):
    """cloud-init 25.x reports a transient systemd reply as a unit failure while it
    still runs; only its own result once finished may make the guest ready."""
    guest = Guest(list(replies))
    assert ready(guest, tmp_path, monkeypatch) is expected
    assert guest.replies == []


@pytest.mark.parametrize("valid", [True, False])
def test_cached_image_still_requires_matching_published_checksum(tmp_path, monkeypatch, valid):
    expected = b"controlled-image-bytes"
    cached = tmp_path / "cached.qcow2"
    cached.write_bytes(expected if valid else b"wrong-image-bytes")
    distro = dataclasses.replace(machine.DISTROS["debian"], image="fixture.qcow2")

    def published(url: str, target: Path, timeout: float) -> None:
        assert url == f"{distro.url}/{distro.sums}", "the cached image must not be downloaded"
        target.write_text(hashlib.sha512(expected).hexdigest() + "  fixture.qcow2\n")

    monkeypatch.setattr(machine, "_download", published)
    if valid:
        assert machine.base_image(tmp_path / "work", distro, cached).read_bytes() == expected
    else:
        with pytest.raises(vm.MachineError):
            machine.base_image(tmp_path / "work", distro, cached)
    assert cached.read_bytes() == (expected if valid else b"wrong-image-bytes")


def test_selinux_guests_run_the_agent_as_a_login_does():
    assert "unconfined_t" in machine.user_data(machine.DISTROS["fedora"])
    assert "bootcmd" not in machine.user_data(machine.DISTROS["debian"])
