# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Stateless Firewall Module - Low-level nftables execution engine."""

import hashlib
import json
import logging
import pwd
import re
import subprocess
from typing import Any

from ttp.exceptions import FirewallError
from ttp.firewall.builder import _build_ruleset, _has_cgroup_bypass_support, _tor_cgroup
from ttp.paths import resolve
from ttp.state import LOCK_DIR

logger = logging.getLogger("ttp")

# Path to the temporary ruleset file for better debugging (line numbers)
RULES_TEMP_PATH = LOCK_DIR / "ttp.rules"

# Prepended to every full-table replacement. Keeping the create+delete in the same
# nft script as the ruleset makes the swap a single kernel transaction: nft -f
# either commits the whole thing or nothing. Issuing them as separate `nft`
# invocations leaves a window where the table exists but is empty - no redirect
# and no drop - during which traffic egresses in cleartext.
# `add` is idempotent; `delete` removes stale chain declarations as well as
# rules. A flush alone cannot repair a changed hook/type, or a dormant table.
# All three operations are one transaction, including when initially absent.
_TABLE_RESET_PREAMBLE = "add table inet ttp\ndelete table inet ttp\n"


def _apply_table_atomically(ruleset: str, *, timeout: float = 10) -> None:
    """Replace the entire ``inet ttp`` table in one atomic nft transaction.

    Args:
        ruleset: The complete ``table inet ttp { ... }`` definition to install.

    Raises:
        FirewallError: If the transaction fails; the previous table is left intact.
    """
    _run_nft_string(_TABLE_RESET_PREAMBLE + ruleset.strip() + "\n", timeout=timeout)


def _run_nft(args: list[str]) -> None:
    """Execute an nft CLI command synchronously.

    Args:
        args: Command arguments to append to ``nft`` (e.g. ``["add", "table", "inet", "ttp"]``).

    Raises:
        subprocess.CalledProcessError: If the ``nft`` command exits with non-zero status.
    """
    subprocess.run(
        [resolve("nft"), *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )


def _run_nft_handle(args: list[str]) -> int | None:
    """Run an nft command that adds one rule and return that rule's handle."""
    res = subprocess.run(
        [resolve("nft"), "--echo", "--handle", *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    found = re.search(r"# handle (\d+)", res.stdout or "")
    return int(found.group(1)) if found else None


def read_counters() -> dict[str, int]:
    """Return the packet count of each named counter in ``inet ttp``.

    Empty when the table is absent or nft cannot be reached, so a caller that
    cannot measure is never handed a zero it might read as evidence.
    """
    try:
        res = subprocess.run(
            [resolve("nft"), "-j", "list", "counters", "table", "inet", "ttp"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return {}

    try:
        payload = json.loads(res.stdout)
    except (json.JSONDecodeError, ValueError):
        return {}

    counters: dict[str, int] = {}
    for entry in payload.get("nftables", []):
        counter = entry.get("counter") if isinstance(entry, dict) else None
        if isinstance(counter, dict) and "name" in counter:
            try:
                counters[str(counter["name"])] = int(counter.get("packets", 0))
            except (TypeError, ValueError):
                continue
    return counters


def read_table_listing() -> str | None:
    """`nft list table inet ttp` as text, or ``None`` when the table is absent or unreadable."""
    try:
        res = subprocess.run(
            [resolve("nft"), "list", "table", "inet", "ttp"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return res.stdout if res.returncode == 0 else None


def table_fingerprint() -> str | None:
    """SHA-256 of `nft -s list table inet ttp`, or ``None`` if the table cannot be read.

    ``-s`` (stateless) leaves counter values out, so the fingerprint changes when
    the rules do and not when traffic moves a counter. ``ttp start`` records it
    in the lock and the watchdog compares against it (#80): a table can keep
    every chain name - a flush does - while holding no rules at all.
    """
    try:
        res = subprocess.run(
            [resolve("nft"), "-s", "list", "table", "inet", "ttp"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    return hashlib.sha256(res.stdout.encode()).hexdigest()


def _run_nft_string(ruleset: str, *, timeout: float = 10) -> None:
    """Inject a complex ruleset string directly into nft via stdin.

    The ruleset is piped to ``nft -f -`` rather than staged in a file under
    ``/run/ttp``. Writing it to a fixed name and then having ``nft`` reopen
    that name resolves the path twice: the write could follow a symlink and
    truncate an arbitrary file as root, and the second resolution could be
    steered at a different file again in between. ``nft`` still reports syntax
    errors with line numbers when reading stdin, which is the only reason the
    temporary file existed.

    Args:
        ruleset: The complete nftables ruleset definition string.

    Raises:
        FirewallError: If running ``nft -f -`` fails.
    """
    try:
        subprocess.run(
            [resolve("nft"), "-f", "-"],
            input=ruleset.strip() + "\n",
            capture_output=True,
            text=True,
            check=True,
            timeout=timeout,
        )
    except (OSError, subprocess.CalledProcessError) as e:
        error_msg = str(e)
        if hasattr(e, "stderr") and e.stderr:
            error_msg = e.stderr.strip()
        raise FirewallError(error_msg)


def apply_rules(
    tor_user: str,
    transport_port: int = 9041,
    dns_port: int = 9054,
    allow_root: bool = False,
    lan_bypass: bool = False,
    bypass_uids: list[int] | None = None,
    bypass_gids: list[int] | None = None,
    disable_ipv6: bool = False,
    vpn: dict[str, Any] | None = None,
) -> int:
    """Create the dedicated 'inet ttp' table and inject redirection rules.

    Create Table -> Flush Table -> Apply Ruleset is submitted to nft as a single
    transaction, so the table is never observable in a half-applied state.
    If any step fails, triggers an automatic rollback (table destruction).

    Args:
        tor_user: Username or numeric UID string of the Tor daemon process.
        transport_port: Local TCP port for Tor TransPort redirection.
        dns_port: Local UDP/TCP port for Tor DNSPort redirection.
        allow_root: If True, allows processes running as root (UID 0) to bypass rules.
        lan_bypass: If True, excludes local LAN subnets from redirection.
        bypass_uids: Optional list of numeric UIDs exempted from redirection.
        bypass_gids: Optional list of numeric GIDs exempted from redirection.
        disable_ipv6: If True, forces dropping all IPv6 traffic regardless of host availability.

    Returns:
        The Tor user's numeric UID, as exempted in the table.

    Raises:
        FirewallError: If the tor_user is invalid or rule injection fails.
    """
    # Resolve numeric UID for the tor user to avoid nft resolution issues
    try:
        tor_uid = int(tor_user) if tor_user.isdigit() else pwd.getpwnam(tor_user).pw_uid
    except KeyError as e:
        raise FirewallError(f"Tor user '{tor_user}' not found on system.") from e

    from ttp.tor_detect import is_ipv6_supported

    ipv6_avail = is_ipv6_supported() and not disable_ipv6

    # Resolve systemd-resolved UID once, before building the ruleset
    resolved_uid: int | None = None
    for _user in ("systemd-resolve", "systemd-resolved"):
        try:
            resolved_uid = pwd.getpwnam(_user).pw_uid
            break
        except KeyError:
            continue

    vpn_rules = ""
    if vpn is not None:
        from ttp.vpn import VPNPolicy
        from ttp.vpn_guard import transport_rules

        vpn_rules = transport_rules(VPNPolicy.from_snapshot(vpn))

    tor_cgroup = _tor_cgroup(tor_uid)
    if tor_cgroup and not _has_cgroup_bypass_support(tor_cgroup):
        tor_cgroup = ""

    ruleset = _build_ruleset(
        tor_uid=tor_uid,
        transport_port=transport_port,
        dns_port=dns_port,
        ipv6_avail=ipv6_avail,
        allow_root=allow_root,
        lan_bypass=lan_bypass,
        bypass_uids=bypass_uids,
        bypass_gids=bypass_gids,
        resolved_uid=resolved_uid,
        cgroup_bypass=False if vpn is not None else _has_cgroup_bypass_support(),
        vpn_transport=vpn_rules,
        tor_cgroup=tor_cgroup,
    )

    try:
        _apply_table_atomically(ruleset)
        # A new connection's packet already past nat output when the table appears meets
        # filter_out un-redirected. That is no failed redirect, but one packet on an alarm
        # counter cuts the session off; a real failure counts again at the next connection.
        _run_nft(["reset", "counters", "table", "inet", "ttp"])
        logger.info(f"Stateless rules applied. Tor user ({tor_user}, UID {tor_uid}) is exempt.")
    except Exception as e:
        logger.error(f"Firewall injection failed: {e}. Rolling back...")
        destroy_rules()
        if not isinstance(e, FirewallError):
            raise FirewallError(f"Failed to apply stateless rules: {e}") from e
        raise
    return tor_uid


def destroy_rules() -> bool:
    """Destroy the 'ttp' table and clean up firewall rules.

    This is the atomic cleanup operation. It flushes the table, destroys it,
    and verifies that the table is no longer present in kernel state.

    Returns:
        bool: True if the table was successfully destroyed or already gone.

    Raises:
        FirewallError: If table destruction fails and the table remains active.
    """
    # Flush the table first for absolute cleanup safety
    subprocess.run(
        [resolve("nft"), "flush", "table", "inet", "ttp"],
        capture_output=True,
        check=False,
        timeout=10,
    )
    # `delete` is supported by older nft versions (including 1.0.6), unlike
    # `destroy`. The existence check below supplies idempotence when absent.
    result = subprocess.run(
        [resolve("nft"), "delete", "table", "inet", "ttp"],
        capture_output=True,
        check=False,
        timeout=10,
    )
    # returncode 1 with table absent = already clean, not an error
    # to distinguish it, check if the table exists
    # Remove any ruleset file left behind by an older version, on every exit
    # path: TTP no longer writes one (the ruleset is piped to `nft -f -`), and
    # a stale copy of a session's ports, UIDs and bypass list should not
    # outlive the session.
    RULES_TEMP_PATH.unlink(missing_ok=True)

    if result.returncode != 0:
        # Check: does the table still exist?
        check = subprocess.run(
            [resolve("nft"), "list", "table", "inet", "ttp"],
            capture_output=True,
            check=False,
            timeout=10,
        )
        if check.returncode != 0:
            # The table is gone - destroy "failed" because it was already clean
            return True
        # The table still exists - destroy actually failed
        err_msg = result.stderr.decode().strip() if result.stderr else "unknown error"
        logger.error(f"nft delete failed: {err_msg}")
        raise FirewallError(f"Failed to destroy nftables ruleset: {err_msg}")

    return True
