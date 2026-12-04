# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""L01's checkpoint wrapper points at calls ttp start really makes."""

from __future__ import annotations

import importlib
import inspect
import signal

import pytest

from scripts.vm.lifecycle import start_checkpoint
from ttp.commands import start


@pytest.mark.parametrize("phase", list(start_checkpoint.CHECKPOINTS))
def test_every_checkpoint_is_a_call_start_makes(phase) -> None:
    module_name, name = start_checkpoint.CHECKPOINTS[phase]
    assert callable(getattr(importlib.import_module(module_name), name))
    # A rename in start.py must break this test, not silently the VM run.
    assert f"{name}(" in inspect.getsource(start.start_command)


def test_the_action_runs_once_after_the_call_returns(monkeypatch) -> None:
    from ttp import dns

    order = []
    monkeypatch.setattr(dns, "apply_dns", lambda **_k: order.append("apply") or {"backup": True})
    monkeypatch.setattr(start_checkpoint.os, "kill", lambda pid, sig: order.append(sig))
    start_checkpoint.install("dns", "interrupt")
    assert dns.apply_dns() == {"backup": True}
    dns.apply_dns()
    assert order == ["apply", signal.SIGTERM, "apply"]
