# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Session integrity checks and auto-healing logic."""

import logging
import os
import subprocess
from pathlib import Path
from typing import Optional

from ttp import dns, firewall, state, tor_control
from ttp.paths import resolve
from ttp.watchdog.progress import CheckDeadline, bounded_check

logger = logging.getLogger("ttp")

#: How long Tor may take to answer on its control socket, in seconds.
TOR_ANSWER_TIMEOUT = 4

#: Leak-reject counter readings from the previous check. The counters are
#: cumulative, so alarming on their absolute value would fail every later check
#: - the re-check after healing included - once a single packet had matched.
_counter_baseline: dict[str, int] = {}


def reset_counter_baseline() -> None:
    """Forget previous counter readings, so the next one is compared against zero."""
    _counter_baseline.clear()


def _new_since_last_check(name: str, current: int) -> int:
    """Packets counted by *name* since the previous check, remembering *current*.

    With no previous reading the baseline is zero, so a watchdog started while
    the counter is already non-zero still alarms. A reading below the previous
    one means the table was reloaded and its counters restarted from zero, so
    all of *current* is new.
    """
    previous = _counter_baseline.get(name, 0)
    _counter_baseline[name] = current
    return current - previous if current >= previous else current


def check_system_integrity() -> tuple[Optional[str], Optional[str]]:  # noqa: C901 - capped by #253; may not grow
    """Verify Tor connection, firewall rules and DNS overlay.

    Returns:
    --------
    tuple[Optional[str], Optional[str]]
        (failed_component, error_message)
        e.g., ("dns", "overlay unmounted") or (None, None) if all is healthy.
    """
    lock = state.read_lock()
    if lock and lock.get("apparmor") is not None:
        from ttp.apparmor import observe as observe_apparmor

        confinement = observe_apparmor(lock["apparmor"], lock.get("tor_uid"))
        if confinement["state"] != "enforced":
            if confinement["reason"] == "apparmor.tor_inactive":
                # Preserve bounded Tor-only healing. The restarted instance
                # must pass this same confinement check before being healthy.
                return "tor", "Managed Tor service is inactive"
            return "apparmor", confinement["reason"]
    if lock and lock.get("vpn") is not None:
        from ttp.vpn import VPNPolicy, observe

        try:
            observation = observe(VPNPolicy.from_snapshot(lock["vpn"]), lock["tor_uid"])
            if observation["state"] != "constrained":
                return "vpn", observation["reason"]
        except Exception:
            return "vpn", "vpn.evidence_invalid"

    # 1. DNS Overlay mount check
    target = dns.RESOLV_CONF
    if os.path.islink(str(dns.RESOLV_CONF)):
        target = Path(os.path.realpath(str(dns.RESOLV_CONF)))
    if not dns._is_mount_point(str(target)):
        return "dns", "resolv.conf overlay mount has been unmounted"

    # Verify content points to localhost nameservers only
    try:
        content = Path("/etc/resolv.conf").read_text(encoding="utf-8")
        nameservers = []
        for line in content.splitlines():
            line = line.strip()
            if line.startswith("nameserver"):
                parts = line.split()
                if len(parts) >= 2:
                    nameservers.append(parts[1])
        if not nameservers:
            return "dns", "resolv.conf has no nameservers configured"
        for ns in nameservers:
            if ns not in ("127.0.0.1", "::1"):
                return (
                    "dns",
                    f"resolv.conf nameserver points to non-local resolver: {ns}",
                )
    except Exception as e:
        return "dns", f"Failed to read/verify resolv.conf: {e}"

    # 1b. Check systemd-resolved if it was active on startup
    if lock:
        dns_backup = lock.get("dns_backup")
        if dns_backup and dns_backup.get("systemd_resolved"):
            resolved_config = Path("/run/systemd/resolved.conf.d/ttp.conf")
            if not resolved_config.exists():
                return (
                    "dns",
                    "systemd-resolved drop-in configuration file has been deleted",
                )
            res_resolved = subprocess.run(
                [resolve("systemctl"), "is-active", "systemd-resolved"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if res_resolved.stdout.strip() != "active":
                return "dns", "systemd-resolved systemd service is inactive/stopped"

    # 2. The table must be the one this session applied, rule for rule (#80).
    # Chain names alone let a flushed table through - no rules, everything in
    # cleartext - and any single rule deleted or `accept` inserted likewise.
    # Nothing recorded to compare against is a failure, not a pass: otherwise a
    # start that could not read the table back would turn this check off.
    recorded = lock.get("table_fingerprint") if lock else None
    if not recorded:
        return "firewall", "the session records no nftables table to compare against"
    current = firewall.table_fingerprint()
    if current is None:
        return "firewall", "nftables 'inet ttp' table is missing or unreadable"
    if current != recorded:
        return "firewall", "nftables 'inet ttp' table differs from the one this session applied"

    # 2b. The un-redirected rejects must be unreachable, so a non-zero count is an
    # alarm about TTP itself. `nat output` has already rewritten a non-bypassed
    # process's destination to 127.0.0.1 before filter_out runs, and a bypassed
    # process is accepted above these rules. The only way either fires is that the
    # redirect the whole design rests on did not happen, e.g. a foreign nat chain
    # that bound the connection before TTP's could (#29).
    # Alarm on what is new since the previous check, not on the running total;
    # see _counter_baseline. An empty reading is skipped without touching the
    # baseline, so it is neither an alarm nor a reason to re-report old packets.
    counters = firewall.read_counters()
    for name, what in (
        ("tcp_unredirected_rejected", "Un-redirected TCP"),
        ("dns_unredirected_rejected", "Un-redirected DNS"),
    ):
        if name not in counters:
            continue
        fired = _new_since_last_check(name, counters[name])
        if fired:
            # Returning here leaves the counters after this one unread, so
            # anything new on them is still new at the next check.
            return (
                "firewall",
                f"{what} reject rule matched {fired} packet(s) since the last check, which "
                f"is only reachable when the NAT redirect has failed",
            )

    # 3. Tor. Its own deadline, inside the one of the whole check: a Tor too busy to
    # answer (any local user can open connections until it is) is a failure of Tor, which
    # is restarted once, and not of the watchdog, which cuts the session off at once.
    try:
        return bounded_check(_check_tor, TOR_ANSWER_TIMEOUT)
    except CheckDeadline:
        return "tor", f"Tor did not answer within {TOR_ANSWER_TIMEOUT} s"


def _check_tor() -> tuple[Optional[str], Optional[str]]:
    """Query Tor's control socket, or systemd when it is not there: ``("tor", why)`` if Tor is not working."""
    ctrl = tor_control.get_controller()
    if ctrl is not None:
        try:
            with ctrl:
                ctrl.get_info("status/bootstrap-phase")
        except Exception as e:
            return "tor", f"Tor control interface unresponsive: {e}"
    else:
        # Control socket unavailable - fall back to systemd service status
        res_tor = subprocess.run(
            [resolve("systemctl"), "is-active", "ttp-tor"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if res_tor.stdout.strip() != "active":
            return "tor", "Tor systemd service is inactive/stopped"

    return None, None


def attempt_auto_healing(failed_component: str) -> bool:
    """Attempt to dynamically repair a failed session component.

    Returns:
    --------
    bool
        True if the healing commands succeeded, False otherwise.
    """
    lock = state.read_lock()
    if not lock:
        return False

    logger.warning(
        "Watchdog: Initiating auto-healing for failed component '%s'...",
        failed_component,
    )
    try:
        if failed_component == "tor":
            # Tor's ports are free between its stop and its start, and any local
            # user can bind them: the redirect to them is blocked meanwhile. A
            # failed restart keeps the block, and the changed table then makes
            # the next check fail closed.
            held = firewall.block_tor_ports(lock.get("transport_port", 9041), lock.get("dns_port", 9054))
            logger.info("Watchdog: Restarting Tor service via systemctl...")
            res = subprocess.run(
                [resolve("systemctl"), "restart", "ttp-tor.service"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if res.returncode == 0:
                firewall.unblock_tor_ports(held)
                logger.info("Watchdog: Restarted Tor service successfully.")
                return True
            else:
                logger.error(
                    "Watchdog: Failed to restart Tor service: %s",
                    res.stderr.strip() if res.stderr else f"Exit code {res.returncode}",
                )
                return False
        else:
            # dns and firewall tampering: fail closed immediately.
            logger.error(
                "Watchdog: Tampering or failure detected on critical component '%s'. "
                "Fail-closed policy active: auto-healing skipped.",
                failed_component,
            )
            return False
    except Exception as e:
        logger.error("Watchdog: Auto-healing failed for '%s': %s", failed_component, e)
        return False
