# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Systemd-resolved configuration management for TTP.

Provides utilities to configure systemd-resolved to forward DNS queries
to Tor's DNSPort (with IPv6 fallback if available) and restore the original
DNS configuration upon session teardown.
"""

from __future__ import annotations

import logging
import os
import stat
import subprocess
from pathlib import Path

from ttp.exceptions import DNSError
from ttp.paths import resolve

logger = logging.getLogger("ttp")

RESOLVED_CONF_DIR = Path("/run/systemd/resolved.conf.d")
RESOLVED_CONF_FILE = RESOLVED_CONF_DIR / "ttp.conf"
#: The account systemd-resolved runs as; it must be able to read the drop-in directory.
RESOLVED_USER = "systemd-resolve"


def _resolved_can_read(info: os.stat_result) -> bool:
    """Return True if systemd-resolved's service user can list and enter a directory with *info*.

    The user is looked up by name. When the account does not exist (resolved
    runs under ``DynamicUser=`` or another name), only the "other" bits count,
    because nothing else is known about the user it will run as.
    """
    import pwd

    try:
        account = pwd.getpwnam(RESOLVED_USER)
    except KeyError:
        account = None
    mode = stat.S_IMODE(info.st_mode)
    if account is not None and info.st_uid == account.pw_uid:
        return mode & 0o500 == 0o500
    if account is not None and info.st_gid == account.pw_gid:
        return mode & 0o050 == 0o050
    return mode & 0o005 == 0o005


def _prepare_directory() -> None:
    """Make sure the drop-in directory exists and systemd-resolved can read it.

    A directory TTP creates gets mode 0755. A directory that already exists
    belongs to the administrator or another tool: its mode is left alone
    (#346), because a mode TTP changed would have to be remembered and put
    back, which ADR 0016 avoids. If resolved cannot read it, TTP's drop-in
    would be ignored and DNS would not go to Tor, so the start is refused with
    the command that fixes it.

    Raises
    ------
    DNSError
        If the existing directory is not readable by systemd-resolved.
    """
    try:
        RESOLVED_CONF_DIR.mkdir(parents=True)
    except FileExistsError:
        if not _resolved_can_read(RESOLVED_CONF_DIR.stat()):
            raise DNSError(
                f"{RESOLVED_CONF_DIR} exists but systemd-resolved ({RESOLVED_USER}) cannot read it, "
                f"so it would ignore TTP's DNS settings. TTP does not change the mode of a directory "
                f"it did not create. Make it readable, usually with: chmod 0755 {RESOLVED_CONF_DIR}"
            ) from None
        return
    # mkdir's mode is filtered by the umask (0027 or 0077 on hardened hosts),
    # so set it explicitly on the directory TTP just created.
    RESOLVED_CONF_DIR.chmod(0o755)


def is_resolved_active(*, strict: bool = False) -> bool:
    """Return True if systemd-resolved is active (running)."""
    try:
        res = subprocess.run(
            [resolve("systemctl"), "is-active", "systemd-resolved"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        status = res.stdout.strip()
        if status == "active" and res.returncode == 0:
            return True
        if strict and not (status in {"inactive", "failed", "unknown"} and res.returncode in {3, 4}):
            raise DNSError("Cannot determine whether systemd-resolved is active")
        return False
    except Exception as exc:
        if strict:
            raise DNSError(f"Cannot inspect systemd-resolved service state: {exc}") from exc
        return False


def _restart_resolved() -> None:
    """Restart systemd-resolved on its current drop-ins, then drop its cache.

    A failed restart raises. A failed flush is only logged: it is the least
    important step, already unchecked when resolvectl runs and fails.
    """
    subprocess.run(
        [resolve("systemctl"), "restart", "systemd-resolved"],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    try:
        subprocess.run(
            [resolve("resolvectl"), "flush-caches"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except Exception as e:
        logger.debug("Failed to flush systemd-resolved caches: %s", e)


def apply_resolved(dns_port: int, disable_ipv6: bool = False) -> bool:
    """Write volatile resolved configuration and restart systemd-resolved.

    Parameters
    ----------
    dns_port:
        The port Tor's DNSPort is listening on.
    disable_ipv6:
        If True, do not configure IPv6 DNS address.

    Returns
    -------
    bool
        True if systemd-resolved was active and successfully configured.
    """
    if not is_resolved_active():
        return False

    from ttp.system_info import is_ipv6_supported

    dns_servers = f"127.0.0.1:{dns_port}"
    if is_ipv6_supported() and not disable_ipv6:
        dns_servers += f" [::1]:{dns_port}"

    config_content = (
        "[Resolve]\n"
        f"DNS={dns_servers}\n"
        "FallbackDNS=\n"
        "Domains=~.\n"
        "DNSOverTLS=no\n"
        "DNSSEC=no\n"
        "MulticastDNS=no\n"
        "LLMNR=no\n"
        "Cache=no-negative\n"
    )

    _prepare_directory()
    try:
        # resolved reads the drop-in as its service user. A root umask of 0027
        # or 0077 must not hide TTP's public DNS settings.
        RESOLVED_CONF_FILE.write_text(config_content, encoding="utf-8")
        RESOLVED_CONF_FILE.chmod(0o644)

        _restart_resolved()
        logger.info("Configured systemd-resolved for Tor DNS redirection.")
        return True
    except Exception as e:
        logger.error("Failed to apply systemd-resolved configuration: %s", e)
        # Attempt immediate cleanup if we failed partially
        restore_resolved()
        raise


def restore_resolved() -> None:
    """Remove TTP's drop-in, and its directory if that is left empty, then restart systemd-resolved.

    The directory is removed only when empty: drop-ins of other tools keep it,
    and an empty ``resolved.conf.d`` has no effect on resolved. Failures are
    logged, not raised, so the rest of the teardown still runs.
    """
    try:
        if RESOLVED_CONF_FILE.exists():
            RESOLVED_CONF_FILE.unlink()
    except OSError as e:
        logger.warning("Failed to remove systemd-resolved drop-in: %s", e)
    try:
        RESOLVED_CONF_DIR.rmdir()
    except OSError:
        pass  # absent, or holds other drop-ins: both are left as they are.

    try:
        _restart_resolved()
    except Exception as e:
        logger.warning("Failed to restart systemd-resolved during restore: %s", e)
