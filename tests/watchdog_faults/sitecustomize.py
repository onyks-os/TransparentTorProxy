# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Faults inside the watchdog process, for the disposable chaos VM only (#218).

Some failures cannot be produced from outside the watchdog: an integrity check
that hangs, an event subscription that dies, a readback of the rules that
fails. Production code has no hook for them, by decision: this module patches
the functions in memory instead. It reaches the watchdog only through a systemd
drop-in that ``scripts/vm/lifecycle/chaos.sh`` writes in the guest when
``CHAOS_INTERNAL_FAULTS=1``, putting this directory on ``PYTHONPATH``; Python
imports ``sitecustomize`` at startup. Nothing installs it anywhere else.

Every fault stays dormant until the chaos sweep creates its trigger file in
``TRIGGER_DIR``, so the session starts healthy and the fault meets a running
watchdog. The sweep removes the trigger once the killswitch is engaged, so a
watchdog that systemd restarts afterwards is not faulted again.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

TRIGGER_DIR = Path("/run/ttp-test-faults")
POLL_SECONDS = 0.5


def armed(name: str) -> bool:
    """Whether the sweep has asked for fault *name*."""
    return (TRIGGER_DIR / name).exists()


def _when_armed(name: str, action) -> None:  # type: ignore[no-untyped-def]
    """Run *action* once, on a daemon thread, as soon as *name* is armed."""

    def wait() -> None:
        while not armed(name):
            time.sleep(POLL_SECONDS)
        action()

    threading.Thread(target=wait, name=f"ttp-test-fault-{name}", daemon=True).start()


def install() -> None:
    """Patch the watchdog's integrity check, rules readback and event subscriptions."""
    import ttp.firewall
    from ttp.watchdog import subscriptions, supervisor

    check = supervisor.check_system_integrity

    def slow_check():  # type: ignore[no-untyped-def]
        # A check that never returns: bounded_check's SIGALRM must cut it off
        # and the supervisor contain with watchdog.check_timeout.
        if armed("check_timeout"):
            time.sleep(3600)
        return check()

    supervisor.check_system_integrity = slow_check

    fingerprint = ttp.firewall.table_fingerprint

    def failed_readback():  # type: ignore[no-untyped-def]
        # integrity.py reads ttp.firewall.table_fingerprint at call time.
        return None if armed("readback_failed") else fingerprint()

    ttp.firewall.table_fingerprint = failed_readback

    opened = subscriptions.EventSubscriptions.open

    def open_with_faults(self) -> None:  # type: ignore[no-untyped-def]
        opened(self)

        def close_netlink() -> None:
            # The socket dies under the supervisor's select(): the next pass
            # must fail and engage the killswitch, never wait on nothing.
            if self.netlink_socket is not None:
                self.netlink_socket.close()

        def lose_inotify() -> None:
            # The watch is removed (the kernel queues IN_IGNORED) and cannot be
            # re-added: the supervisor must raise, not run without a watch.
            def fail_readd() -> None:
                self.wd_real = self.wd_link = -1

            self.readd_watch = fail_readd
            self._libc.inotify_rm_watch(self.inotify_fd, self.wd_real)

        _when_armed("netlink_lost", close_netlink)
        _when_armed("inotify_lost", lose_inotify)

    subscriptions.EventSubscriptions.open = open_with_faults


if os.environ.get("TTP_TEST_FAULTS") == "1":
    install()
