# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Run `ttp start` and act at one acknowledged phase checkpoint (L01).

Runs in the guest, as root, with TTP's own Python:

    start_checkpoint.py PHASE interrupt -- [ttp start options]
    start_checkpoint.py PHASE fail -- [ttp start options]
    start_checkpoint.py PHASE SCRIPT -- [ttp start options]

PHASE names the call that ends a phase of ``ttp start`` (see
docs/web/explanation/startup.md). When that call returns, ``interrupt`` sends
SIGTERM to this process, so start's own handler unwinds from exactly that
point. ``fail`` makes the call of a phase before the session record fail
instead, with the error it raises in production, so start's own handler for
that phase runs; the call fails without effect, as each of them undoes its own
partial change. A SCRIPT is run with bash instead, before start goes on:
startup.sh uses it to send a beacon and start the streams the moment the first
barrier is committed.

Nothing in TTP is changed for the test: the phase's function is wrapped in
its module, where start.py looks it up at call time.
"""

from __future__ import annotations

import importlib
import os
import signal
import subprocess
import sys

#: Phase -> (module, function) whose return ends that phase.
CHECKPOINTS = {
    "tor": ("ttp.commands.start", "setup_managed_tor"),
    "rules": ("ttp.firewall", "apply_rules"),
    "dns": ("ttp.dns", "apply_dns"),
    "record": ("ttp.state", "write_lock"),
    "watchdog": ("ttp.watchdog", "start_watchdog"),
    "verification": ("ttp.commands.start", "_verify_tor"),
}

#: Phase -> (module, function, error) that ``fail`` makes raise. Tor's is the
#: call inside setup_managed_tor, so that its handler runs.
FAILURES = {
    "tor": ("ttp.tor_install", "ensure_tor_ready", "TorError"),
    "rules": ("ttp.firewall", "apply_rules", "FirewallError"),
    "dns": ("ttp.dns", "apply_dns", "DNSError"),
    "record": ("ttp.state", "write_lock", "StateError"),
}


def install_failure(phase: str) -> None:
    """Make PHASE's call raise its production error, once, without running it."""
    module_name, name, error = FAILURES[phase]
    module = importlib.import_module(module_name)
    original = getattr(module, name)
    exc_type = getattr(importlib.import_module("ttp.exceptions"), error)
    fired = False

    def failing(*args, **kwargs):
        nonlocal fired
        if fired:
            return original(*args, **kwargs)
        fired = True
        print(f"[L01] checkpoint reached: {phase}", file=sys.stderr, flush=True)
        raise exc_type(f"failure injected by L01 at {name}")

    setattr(module, name, failing)


def install(phase: str, action: str) -> None:
    """Wrap PHASE's function so that ACTION runs once, right after it returns."""
    module_name, name = CHECKPOINTS[phase]
    module = importlib.import_module(module_name)
    original = getattr(module, name)
    fired = False

    def checkpoint(*args, **kwargs):
        nonlocal fired
        result = original(*args, **kwargs)
        if not fired:
            fired = True
            print(f"[L01] checkpoint reached: {phase}", file=sys.stderr, flush=True)
            if action == "interrupt":
                os.kill(os.getpid(), signal.SIGTERM)
            else:
                subprocess.run(["bash", action], check=True)
        return result

    setattr(module, name, checkpoint)


def main(argv: list[str]) -> None:
    if len(argv) < 3 or argv[0] not in CHECKPOINTS or argv[2] != "--":
        sys.exit(f"usage: start_checkpoint.py {{{','.join(CHECKPOINTS)}}} interrupt|fail|SCRIPT -- [start options]")
    if argv[1] == "fail":
        if argv[0] not in FAILURES:
            sys.exit(f"fail: only {','.join(FAILURES)}")
        install_failure(argv[0])
    else:
        install(argv[0], argv[1])
    from ttp.cli import app

    sys.argv = ["ttp", "start", *argv[3:]]
    app()


if __name__ == "__main__":
    main(sys.argv[1:])
