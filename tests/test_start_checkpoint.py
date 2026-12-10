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


@pytest.mark.parametrize("phase", list(start_checkpoint.FAILURES))
def test_every_failure_is_a_call_start_makes_and_handles(phase) -> None:
    from ttp.commands import _tor_setup

    module_name, name, error = start_checkpoint.FAILURES[phase]
    assert callable(getattr(importlib.import_module(module_name), name))
    source = inspect.getsource(start.start_command) + inspect.getsource(_tor_setup.setup_managed_tor)
    assert f"{name}(" in source
    # The injected error must be the one start's handler for this phase catches.
    assert f"except {error}" in source


def test_the_failure_is_raised_once_instead_of_the_call(monkeypatch) -> None:
    from ttp import dns
    from ttp.exceptions import DNSError

    calls = []
    monkeypatch.setattr(dns, "apply_dns", lambda **_k: calls.append("apply") or {"backup": True})
    start_checkpoint.install_failure("dns")
    with pytest.raises(DNSError, match="injected"):
        dns.apply_dns()
    assert calls == []
    assert dns.apply_dns() == {"backup": True}
