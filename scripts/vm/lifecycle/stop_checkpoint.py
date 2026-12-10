# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Run `ttp stop` and interrupt it at one teardown checkpoint (L02).

Runs in the guest, as root, with TTP's own Python:

    stop_checkpoint.py PHASE

When PHASE's call returns, SIGINT is sent to this process, as a Ctrl-C would:
stop unwinds from exactly that point, running only what its own ``finally``
blocks run. Nothing in TTP is changed for the test: the call is wrapped in its
module, where ``do_stop`` looks it up at call time.
"""

from __future__ import annotations

import importlib
import os
import signal
import sys

#: Phase -> (module, function) whose return ends that phase of ``do_stop``.
CHECKPOINTS = {
    "lockdown": ("ttp.firewall", "apply_teardown_lockdown"),
    "tor": ("ttp.tor_install", "stop_tor_service"),
    "sockets": ("ttp.commands.lifecycle", "close_redirected_or_retain"),
    "release": ("ttp.firewall", "destroy_rules"),
    "dns": ("ttp.dns", "restore_dns"),
}


def install(phase: str) -> None:
    """Wrap PHASE's function so that SIGINT arrives once, right after it returns."""
    module_name, name = CHECKPOINTS[phase]
    module = importlib.import_module(module_name)
    original = getattr(module, name)
    fired = False

    def checkpoint(*args, **kwargs):
        nonlocal fired
        result = original(*args, **kwargs)
        if not fired:
            fired = True
            print(f"[L02] checkpoint reached: {phase}", file=sys.stderr, flush=True)
            os.kill(os.getpid(), signal.SIGINT)
        return result

    setattr(module, name, checkpoint)


def main(argv: list[str]) -> None:
    if len(argv) != 1 or argv[0] not in CHECKPOINTS:
        sys.exit(f"usage: stop_checkpoint.py {{{','.join(CHECKPOINTS)}}}")
    install(argv[0])
    from ttp.cli import app

    sys.argv = ["ttp", "stop"]
    app()


if __name__ == "__main__":
    main(sys.argv[1:])
