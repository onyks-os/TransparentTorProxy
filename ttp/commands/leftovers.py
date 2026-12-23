# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""What a failed or interrupted ``ttp start`` left on the host (#347).

A failed start undoes its own changes, but the user used to see only "run
``ttp stop --restore-only``", which reads as if the host were half configured
even when nothing remains. :func:`report_host_state` reads the host, not the
session record (as ``stop --restore-only`` does), and prints one of two
summaries: nothing of TTP is in place, or the list of what is, why it stayed
and the command that removes it.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass

from ttp.commands._common import _PREFIX, console, logger
from ttp.paths import resolve_optional

#: The one command that removes every component below, with or without a session record.
RESTORE = "sudo ttp stop --restore-only"


@dataclass(frozen=True)
class Leftover:
    """One TTP component still in place on the host."""

    #: What it is, as the user would look for it (``inet ttp`` table, a unit name).
    name: str
    #: Why it is still there, or that it could not be checked.
    reason: str


def _nft_table(name: str) -> bool:
    """Return True if the ``inet`` table *name* is loaded in the kernel."""
    nft = resolve_optional("nft")
    if nft is None:
        return False
    reply = subprocess.run([nft, "list", "table", "inet", name], capture_output=True, text=True, timeout=10)
    return reply.returncode == 0


def _unit_active(unit: str) -> bool:
    """Return True if systemd reports *unit* active or still starting/stopping."""
    systemctl = resolve_optional("systemctl")
    if systemctl is None:
        return False
    reply = subprocess.run([systemctl, "is-active", unit], capture_output=True, text=True, timeout=10)
    return reply.stdout.strip() in {"active", "activating", "deactivating", "reloading"}


def _vpn_guard() -> bool:
    from ttp.vpn_guard import INTENT

    return INTENT.exists() or _nft_table("ttp_vpn")


def _dns_overlay() -> bool:
    from ttp import dns

    return dns._is_ttp_mount(str(dns.RESOLV_CONF)) or dns.RUNTIME_RESOLV.exists()


def _resolved_dropin() -> bool:
    from ttp import dns_resolved

    return dns_resolved.RESOLVED_CONF_FILE.exists()


#: (name, probe, why it would still be there). Order: what affects traffic first.
CHECKS: tuple[tuple[str, Callable[[], bool], str], ...] = (
    ("nftables table inet ttp", lambda: _nft_table("ttp"), "its removal failed or was not reached"),
    (
        "VPN guard (table inet ttp_vpn)",
        _vpn_guard,
        "kept on purpose: it keeps the host closed instead of sending in cleartext",
    ),
    ("DNS overlay on /etc/resolv.conf", _dns_overlay, "its removal failed or was not reached"),
    ("systemd-resolved drop-in (ttp.conf)", _resolved_dropin, "its removal failed or was not reached"),
    ("ttp-tor.service", lambda: _unit_active("ttp-tor"), "Tor was not stopped"),
    ("ttp-watchdog.service", lambda: _unit_active("ttp-watchdog"), "the watchdog was not stopped"),
)


def find_leftovers() -> list[Leftover]:
    """Probe the host for every TTP component and return those still in place.

    A probe that fails is reported as a leftover that could not be checked:
    the summary must never say "nothing remains" about something it could not see.
    """
    found = []
    for name, probe, reason in CHECKS:
        try:
            present = probe()
        except Exception as exc:  # any failure to look is "unknown", never "absent"
            logger.debug("Cannot check %s: %s", name, exc)
            found.append(Leftover(name, f"could not be checked ({exc})"))
            continue
        if present:
            found.append(Leftover(name, reason))
    return found


def report_host_state() -> None:
    """Print what TTP left on the host: nothing, or each component, why, and how to remove it.

    Prints nothing when not root: an unprivileged process cannot list the
    kernel's tables, so "nothing remains" would be a guess.
    """
    if os.geteuid() != 0:
        return
    leftovers = find_leftovers()
    if not leftovers:
        console.print(
            f"{_PREFIX} No changes left on this host: no TTP firewall table, DNS overlay, "
            "Tor service or watchdog is in place."
        )
        return
    console.print(f"{_PREFIX} [bold yellow]Still in place on this host:[/]")
    for item in leftovers:
        console.print(f"{_PREFIX}   - {item.name}: {item.reason}")
    console.print(f"{_PREFIX} Remove them with: {RESTORE}")
