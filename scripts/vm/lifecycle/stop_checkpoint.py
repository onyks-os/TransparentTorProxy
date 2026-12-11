# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Run `ttp stop` and interrupt it at one teardown checkpoint (L02).

Runs in the guest, as root, with TTP's own Python:

    stop_checkpoint.py PHASE
    stop_checkpoint.py --mark-release

When PHASE's call returns, SIGINT is sent to this process, as a Ctrl-C would:
stop unwinds from exactly that point, running only what its own ``finally``
blocks run. Nothing in TTP is changed for the test: the call is wrapped in its
module, where ``do_stop`` looks it up at call time.

With ``--mark-release`` the stop runs to its end, and the moment it begins to
remove its rules (the deliberate release) is printed on stderr as
``[L02] release starts {"boot_id": ..., "boottime": ...}``: the guest's clock
that NSE's beacons place on the capture's.
"""

from __future__ import annotations

import importlib
import json
import os
import signal
import sys
import time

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


def mark_release() -> None:
    """Print the guest's clock just before the rules start to go."""
    module_name, name = CHECKPOINTS["release"]
    module = importlib.import_module(module_name)
    original = getattr(module, name)

    def marked(*args, **kwargs):
        with open("/proc/sys/kernel/random/boot_id") as f:
            mark = {"boot_id": f.read().strip(), "boottime": time.clock_gettime(time.CLOCK_BOOTTIME)}
        print(f"[L02] release starts {json.dumps(mark)}", file=sys.stderr, flush=True)
        return original(*args, **kwargs)

    setattr(module, name, marked)


def main(argv: list[str]) -> None:
    if argv == ["--mark-release"]:
        mark_release()
    elif len(argv) == 1 and argv[0] in CHECKPOINTS:
        install(argv[0])
    else:
        sys.exit(f"usage: stop_checkpoint.py {{{','.join(CHECKPOINTS)}}} | --mark-release")
    from ttp.cli import app

    sys.argv = ["ttp", "stop"]
    app()


if __name__ == "__main__":
    main(sys.argv[1:])
