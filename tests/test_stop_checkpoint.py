# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""L02's stop checkpoints point at calls ttp stop really makes."""

from __future__ import annotations

import importlib
import inspect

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
