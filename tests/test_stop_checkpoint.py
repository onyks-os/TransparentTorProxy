# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""L02's stop checkpoints point at calls ttp stop really makes."""

from __future__ import annotations

import importlib
import inspect
from pathlib import Path

import pytest

from scripts.vm.lifecycle import stop_checkpoint
from ttp.commands import lifecycle


@pytest.mark.parametrize("phase", list(stop_checkpoint.CHECKPOINTS))
def test_every_checkpoint_is_a_call_stop_makes(phase) -> None:
    module_name, name = stop_checkpoint.CHECKPOINTS[phase]
    assert callable(getattr(importlib.import_module(module_name), name))
    # A rename in do_stop must break this test, not silently the VM run.
    assert f"{name}(" in inspect.getsource(lifecycle.do_stop)


def test_the_interrupt_arrives_once_after_the_call_returns(monkeypatch) -> None:
    from ttp import dns

    order = []
    monkeypatch.setattr(dns, "restore_dns", lambda *_a: order.append("restore") or True)
    monkeypatch.setattr(stop_checkpoint.os, "kill", lambda pid, sig: order.append(sig))
    stop_checkpoint.install("dns")
    assert dns.restore_dns(None) is True
    dns.restore_dns(None)
    assert order == ["restore", stop_checkpoint.signal.SIGINT, "restore"]


def test_the_release_mark_is_printed_before_the_rules_go(monkeypatch, capsys) -> None:
    import json
    import time

    from ttp import firewall

    seen = []
    monkeypatch.setattr(firewall, "destroy_rules", lambda: seen.append(capsys.readouterr().err))
    stop_checkpoint.mark_release()
    before = time.clock_gettime(time.CLOCK_BOOTTIME)
    firewall.destroy_rules()
    prefix = "[L02] release starts "
    assert seen[0].startswith(prefix)
    mark = json.loads(seen[0][len(prefix) :])
    assert mark["boot_id"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    assert before <= mark["boottime"] <= time.clock_gettime(time.CLOCK_BOOTTIME)
