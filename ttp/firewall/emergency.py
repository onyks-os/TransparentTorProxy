# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Stateless Firewall Module - Emergency lockdown, killswitch, and socket slaughter mechanisms."""

import logging
import subprocess

from ttp.exceptions import FirewallError
from ttp.firewall.runner import _apply_table_atomically, _run_nft, _run_nft_handle

logger = logging.getLogger("ttp")

# nft's wording when the target table or chain is simply not there. That is the
# expected, benign case for the teardown helpers below - the session was already
# stopped. Anything else is a real failure of a leak-prevention step and must be
# visible, not swallowed at debug level. "Could not process rule" is not a marker:
# nft starts every refusal of the kernel with it, whatever the reason.
_MISSING_OBJECT_MARKERS = (
    "no such file or directory",
    "does not exist",
)


def _log_teardown_failure(action: str, exc: Exception) -> None:
    """Log a teardown step failure, distinguishing 'already gone' from a real fault.

    A missing table or chain means the session was already torn down and is logged
    at debug level. Every other failure means a leak-prevention rule did not make it
    into the kernel, and is logged at warning level so it is not lost.

    Args:
        action: Human-readable name of the teardown step that failed.
        exc: The exception raised by the nft invocation.
    """
    stderr = ""
    if isinstance(exc, subprocess.CalledProcessError):
        stderr = (exc.stderr or "") if isinstance(exc.stderr, str) else ""

    if any(marker in stderr.lower() for marker in _MISSING_OBJECT_MARKERS):
        logger.debug("%s skipped (table/chain does not exist): %s", action, exc)
    else:
        logger.warning(
            "%s FAILED: %s. Outbound traffic may not be locked down during teardown.",
            action,
            exc,
        )


def apply_teardown_lockdown(tor_uid: int | None = None) -> None:
    """Insert a lockdown drop rule at the top of the filter_out chain in table inet ttp.

    Ensures all non-loopback outbound traffic is dropped during graceful session teardown,
    while permitting the Tor daemon UID to close control connections cleanly.

    Args:
        tor_uid: Optional numeric UID of the Tor daemon process to exempt from lockdown.
    """
    rule = ["insert", "rule", "inet", "ttp", "filter_out"]
    if tor_uid is not None:
        # nft joins its non-option argv into a single buffer and lexes it
        # line-wise, so a newline or ';' inside one argument starts another
        # nft command. This value comes from the session lock, so it must be
        # proved to be a plain non-negative integer before it is formatted in.
        try:
            uid = int(tor_uid)
        except (TypeError, ValueError):
            raise ValueError(f"tor_uid must be an integer, got {tor_uid!r}")
        if uid < 0:
            raise ValueError(f"tor_uid must be non-negative, got {uid}")
        rule += ["meta", "skuid", "!=", str(uid)]
    rule += ["oifname", "!=", "lo", "drop"]

    try:
        _run_nft(rule)
        logger.warning("Teardown lockdown applied: outbound traffic locked.")
    except Exception as e:
        _log_teardown_failure("Teardown lockdown", e)


def block_tor_ports(transport_port: int, dns_port: int) -> list[int]:
    """Reject loopback traffic to Tor's TransPort and DNSPort before Tor stops.

    Both ports are unprivileged: once Tor has stopped, any local user can bind
    them and receive what the redirect still sends there. Inserted at the top
    of filter_out, so it holds until the table is destroyed, and also when the
    teardown keeps the table. Returns the handles of the rules it inserted,
    for :func:`unblock_tor_ports`.
    """
    ports = []
    for value in (transport_port, dns_port):
        port = int(value)
        if not 0 < port < 65536:
            raise ValueError(f"port out of range: {value!r}")
        ports.append(str(port))
    dports = ["{", ", ".join(ports), "}"]
    handles: list[int] = []
    try:
        for proto, verdict in (("udp", ["reject"]), ("tcp", ["reject", "with", "tcp", "reset"])):
            handle = _run_nft_handle(
                [
                    *("insert", "rule", "inet", "ttp", "filter_out"),
                    *("oifname", "lo", "meta", "l4proto", proto, "th", "dport", *dports, *verdict),
                ]
            )
            if handle is not None:
                handles.append(handle)
        logger.warning("Tor's ports are blocked: redirected traffic is rejected.")
    except Exception as e:
        _log_teardown_failure("Tor port block", e)
    return handles


def unblock_tor_ports(handles: list[int]) -> None:
    """Remove the rules :func:`block_tor_ports` inserted, once Tor holds its ports again."""
    for handle in handles:
        _run_nft(["delete", "rule", "inet", "ttp", "filter_out", "handle", str(int(handle))])


def apply_active_socket_slaughter() -> None:
    """Inject temporary reject rules at the top of the filter_out chain.

    Actively terminates pending local connections by sending immediate ICMP Port Unreachable
    for UDP sockets and TCP RST packets for open TCP streams.
    """
    try:
        # 1. Kill pending UDP connections (sends ICMP Port Unreachable to the local process)
        _run_nft(
            [
                "insert",
                "rule",
                "inet",
                "ttp",
                "filter_out",
                "meta",
                "l4proto",
                "udp",
                "counter",
                "reject",
            ]
        )
        # 2. Kill pending TCP connections instantly (sends RST to the local process)
        _run_nft(
            [
                "insert",
                "rule",
                "inet",
                "ttp",
                "filter_out",
                "meta",
                "l4proto",
                "tcp",
                "counter",
                "reject",
                "with",
                "tcp",
                "reset",
            ]
        )
        logger.warning("Active socket slaughter rules applied: resetting pending connections.")
    except Exception as e:
        _log_teardown_failure("Active socket slaughter", e)


def apply_emergency_killswitch(*, timeout: float = 10) -> None:
    """Apply an emergency network killswitch.

    Replaces the 'inet ttp' table with an ultra-restrictive ruleset that drops
    all inbound, outbound, and forwarded network traffic on physical interfaces,
    permitting only local loopback communication.

    Raises:
        FirewallError: If table creation or killswitch ruleset injection fails.
    """
    ruleset = """
    table inet ttp {
        chain filter_out {
            type filter hook output priority filter; policy drop;
            oifname "lo" accept
        }
        chain filter_forward {
            type filter hook forward priority filter; policy drop;
        }
        chain filter_input {
            type filter hook input priority filter; policy drop;
            iifname "lo" accept
        }
    }
    """
    try:
        # Table reset and drop-all ruleset go in as one transaction. Flushing in a
        # separate nft call would briefly leave the table empty, which is an open
        # network at the exact moment integrity has already been lost.
        _apply_table_atomically(ruleset, timeout=timeout)
        logger.warning("Emergency rules application accepted; kernel verification is still required.")
    except Exception as e:
        logger.error(f"Failed to apply emergency killswitch: {e}")
        if not isinstance(e, FirewallError):
            raise FirewallError(f"Failed to apply emergency killswitch: {e}") from e
        raise
