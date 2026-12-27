# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The VPN VM job's injected faults name calls ttp stop really makes."""

import importlib.util
import inspect
import sys
from pathlib import Path

import pytest

from ttp.commands import lifecycle

pytest.importorskip("nse.vm")

VPN = Path(__file__).resolve().parents[1] / "scripts/vm/vpn"


def _runner():
    sys.path.insert(0, str(VPN))
    try:
        spec = importlib.util.spec_from_file_location("vpn_vm_run", VPN / "run.py")
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module  # its dataclasses look themselves up there
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(VPN))


def test_tor_outlives_stop_replaces_the_calls_that_end_tor() -> None:
    script = _runner().tor_outlives_stop("/opt/ttp/venv/bin/python")
    source = inspect.getsource(lifecycle.do_stop)
    # A rename in do_stop must break this test, not silently the VM run:
    # with either call left in place, Tor would stop and the guard go.
    for module, name in (("tor_control", "graceful_shutdown"), ("tor_install", "stop_tor_service")):
        assert f"{module}.{name} = " in script
        assert f"{module}.{name}(" in source
    assert 'test "$code" = 8' in script
