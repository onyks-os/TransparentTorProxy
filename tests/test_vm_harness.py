# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The VM harness: disposable disks, liveness from files, and a gap-free network move."""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "vm_harness", Path(__file__).resolve().parents[1] / "scripts/vm/harness.py"
)
assert _spec and _spec.loader
harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(harness)


@pytest.mark.skipif(shutil.which("qemu-img") is None, reason="qemu-img is required for real disk checks")
@pytest.mark.parametrize("size", [3 * 1024**3, 64 * 1024**3])
def test_disposable_overlay_preserves_large_base_and_original_bytes(tmp_path, size):
    base, overlay = tmp_path / "original.qcow2", tmp_path / "disposable.qcow2"
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(base), str(size)], check=True)
    original_digest = hashlib.sha256(base.read_bytes()).digest()
    harness.create_overlay(base, overlay)
    response = subprocess.run(
        ["qemu-img", "info", "--output=json", str(overlay)], check=True, capture_output=True, text=True
    )
    info = json.loads(response.stdout)
    assert info["virtual-size"] >= size
    assert Path(info["backing-filename"]) == base
    assert hashlib.sha256(base.read_bytes()).digest() == original_digest


def test_liveness_is_read_from_the_pid_file_and_a_zombie_is_down(tmp_path):
    machine = harness.Machine(tmp_path)
    assert not machine.is_up()  # no pid file
    (tmp_path / "qemu.pid").write_text(f"{os.getpid()}\n")
    assert machine.is_up()
    zombie = subprocess.Popen([sys.executable, "-c", "pass"])
    try:
        while Path(f"/proc/{zombie.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z":
            time.sleep(0.01)
        (tmp_path / "qemu.pid").write_text(f"{zombie.pid}\n")
        assert not machine.is_up()
    finally:
        zombie.wait()
    assert not machine.is_up()  # reaped: no such process


def test_a_qemu_that_exits_at_once_fails_the_start_with_its_log(tmp_path, monkeypatch):
    fake = tmp_path / "bin" / "qemu-system-x86_64"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\necho 'could not access KVM' >&2\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    machine = harness.Machine(tmp_path)
    with pytest.raises(RuntimeError, match="could not access KVM"):
        machine.start(
            netdevs=["user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22"], devices=["virtio-net-pci,netdev=n0,id=nic0"]
        )
    assert machine.netdev == "n0"


@pytest.mark.parametrize("handover", [None, "b3"])
def test_network_move_unplugs_before_the_new_network_and_hands_the_capture_over(tmp_path, handover):
    """The new capture must exist before the new NIC, and only after the old NIC is gone."""
    calls = []
    listings = iter(["nic0: index=0,type=nic\n \\ n0: index=0,type=user", " \\ n0: index=0,type=user"])

    class Fake(harness.Machine):
        def qmp(self, command, arguments=None):
            calls.append((command, arguments))

        def send_monitor_command(self, command):
            calls.append(("hmp", command))
            return next(listings) if command == "info network" else ""

    (tmp_path / "netdev").write_text("n0\n")
    Fake(tmp_path).swap_network("192.168.77.0/24", hostfwd="tcp:127.0.0.1:2222-:22", capture=handover)
    names = [c[0] if c[0] != "hmp" else c[1].split()[0] for c in calls]
    expected = ["device_del", "info", "info"]
    expected += ["object-del"] if handover else []
    expected += ["netdev_del", "netdev_add"]
    expected += ["object-add"] if handover else []
    expected += ["device_add"]
    assert names == expected
    assert ("hmp", "netdev_add user,id=n1,net=192.168.77.0/24,hostfwd=tcp:127.0.0.1:2222-:22") in calls
    if handover:
        added = next(arguments for command, arguments in calls if command == "object-add")
        assert added["netdev"] == "n1"
        assert added["file"] == str(tmp_path / "b3.pcap")
    assert calls[-1] == ("device_add", {"driver": "virtio-net-pci", "netdev": "n1", "id": "nic0"})
    assert (tmp_path / "netdev").read_text().strip() == "n1"


def test_the_command_line_returns_the_guest_exit_code(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(harness.Machine, "execute", lambda self, script, timeout: (3, "guest output\n"))
    assert harness.main([str(tmp_path), "execute", "false"]) == 3
    assert capsys.readouterr().out == "guest output\n"
