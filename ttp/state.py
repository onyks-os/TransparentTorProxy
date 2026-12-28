# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""State management - Volatile lock file for crash-safe operations.

This module acts as the "memory" of TTP. It tracks active sessions
using a JSON-formatted lock file stored in ``/run/ttp/`` (a ``tmpfs``
mount).  Because the lock lives on a volatile filesystem, it vanishes
on reboot, eliminating stale-lock issues after power loss.

TTP's persistent paths are ``/var/lib/ttp/`` (markers written by ``ttp.ux``
and ``ttp.selinux``) and Tor's cache in ``/var/lib/tor/ttp/``; neither holds
session state.

Lock File: /run/ttp/ttp.lock (volatile - tmpfs).
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ttp.exceptions import StateError

logger = logging.getLogger("ttp")

LOCK_DIR = Path("/run/ttp")
LOCK_PATH = LOCK_DIR / "ttp.lock"

# The only part of the runtime directory the unprivileged watchdog owns.
WATCHDOG_DIR = LOCK_DIR / "watchdog"

#: Free space /run must have before a start. At its largest TTP holds there its
#: log, 2 MiB at the cap (commands/_logging.py), and TMPFS_RECORDS_BYTES of
#: everything else. The threshold is at least twice their sum, so the space can
#: shrink after the check without an ENOSPC in the middle of a session.
MIN_TMPFS_BYTES = 5 * 1024 * 1024
#: Everything but the log: lock, torrc, resolv.conf, volatile units and records.
#: Measured by scripts/vm/lifecycle/tmpfs.py (#353): /run grew by 88 KiB at the
#: peak, over restarts, an emergency and an interrupted start with sixteen bypass
#: entries and desktop notifications. Seven required-VPN sessions in a row held
#: 40 KiB of files (scripts/vm/vpn/run.py --faults). Rounded up to 256 KiB.
TMPFS_RECORDS_BYTES = 256 * 1024


def _watchdog_gid() -> int | None:
    """Return the ttp-watchdog GID, or ``None`` when the account is absent."""
    import pwd

    try:
        return pwd.getpwnam("ttp-watchdog").pw_gid
    except KeyError:
        return None


def ensure_runtime_dir() -> None:
    """Create ``/run/ttp``, owned by root, and the watchdog's own subdirectory.

    Must be called early in the CLI startup before any I/O that targets
    the runtime directory (lock file, log file, torrc, etc.).

    The directory itself stays **root-owned**. Root creates several files in
    here by fixed name -- the lock, the log, the generated ``resolv.conf`` and
    the nftables ruleset -- and reopens them by path. Handing the directory to
    ttp-watchdog let that account unlink any of those entries and put a symlink
    in their place (the directory carries no sticky bit), which redirected a
    root-privileged create, chmod, write or bind-mount to a file of its
    choosing. Ownership of the directory is the capability; the individual
    files' 0600 modes never protected against it.

    The watchdog needs two things and gets exactly those: group search/read on
    this directory so it can read the lock, and its own subdirectory for
    anything it writes itself.
    """
    LOCK_DIR.mkdir(parents=True, exist_ok=True)
    gid = _watchdog_gid()
    os.chown(LOCK_DIR, 0, gid if gid is not None else 0)
    os.chmod(LOCK_DIR, 0o750 if gid is not None else 0o700)

    if gid is None:
        return

    # Derived from LOCK_DIR rather than the module constant so that callers
    # (and tests) which redirect LOCK_DIR move the whole tree together.
    watchdog_dir = LOCK_DIR / WATCHDOG_DIR.name
    watchdog_dir.mkdir(parents=True, exist_ok=True)
    os.chown(watchdog_dir, _watchdog_uid_or_root(), gid)
    os.chmod(watchdog_dir, 0o700)


def _watchdog_uid_or_root() -> int:
    """Return the ttp-watchdog UID, falling back to root when absent."""
    import pwd

    try:
        return pwd.getpwnam("ttp-watchdog").pw_uid
    except KeyError:
        return 0


def check_tmpfs_space(min_bytes: int = MIN_TMPFS_BYTES) -> None:
    """Abort if ``/run`` (tmpfs) has insufficient free space.

    Must be called **before** any I/O to ``/run`` so that TTP
    fails fast instead of crashing mid-setup with ``ENOSPC``.

    Raises
    ------
    StateError
        If free space on ``/run`` is below *min_bytes*.
    """
    try:
        usage = shutil.disk_usage("/run")
        if usage.free < min_bytes:
            free_mb = usage.free / (1024 * 1024)
            min_mb = min_bytes / (1024 * 1024)
            raise StateError(
                f"Insufficient space on /run (tmpfs): {free_mb:.1f}MB free, "
                f"minimum {min_mb:.1f}MB required. "
                f"Free space before starting TTP."
            )
    except OSError as exc:
        # Not fatal: a /run that cannot be used fails at the first write, before
        # any rule is loaded. (StateError is not an OSError, so the error raised
        # above is never caught here.)
        logger.warning("Cannot check the free space on /run: %s", exc)


def write_lock(
    *,
    pid: int | None = None,
    dns_backup: Any = None,
    transport_port: int = 9041,
    dns_port: int = 9054,
    allow_root: bool = False,
    lan_bypass: bool = True,
    interface: str | None = None,
    bypass_users: list[str] | None = None,
    bypass_groups: list[str] | None = None,
    use_bridges: bool = False,
    bridge_file: str | None = None,
    bridges: list[str] | None = None,
    external_daemon: bool = False,
    no_ipv6: bool = False,
    tor_uid: int | None = None,
    table_fingerprint: str | None = None,
    session_id: str | None = None,
    watchdog_requested: bool = False,
    settings: dict[str, Any] | None = None,
    settings_origins: dict[str, str] | None = None,
    notification_target: dict[str, Any] | None = None,
    vpn: dict[str, Any] | None = None,
    apparmor: dict[str, Any] | None = None,
) -> None:
    """Write the session lock file with the current state.

    Parameters
    ----------
    pid:
        PID to record.  Defaults to the current process.
    dns_backup:
        Original DNS data (resolv.conf mount target dictionary).
    transport_port:
        The customized or default TransPort port.
    dns_port:
        The customized or default DNSPort port.
    allow_root:
        True to allow root processes to bypass Tor.
    lan_bypass:
        True to exempt LAN subnet traffic from Tor routing.
    interface:
        The name of the primary active interface being proxyed.
    bypass_users:
        List of system users bypassed from Tor routing.
    bypass_groups:
        List of system groups bypassed from Tor routing.
    use_bridges:
        True if Tor bridges support is enabled.
    bridge_file:
        Path to the bridge file, if provided.
    bridges:
        List of configured bridge lines.
    tor_uid:
        The resolved UID of the Tor daemon process.
    table_fingerprint:
        firewall.table_fingerprint() of the table this session applied; the
        watchdog treats any other table as tampering (#80).
    """
    try:
        data = {
            "session_id": session_id or str(uuid.uuid4()),
            "phase": "running",
            "watchdog_requested": watchdog_requested,
            "settings": settings,
            "settings_origins": settings_origins,
            "notification_target": notification_target,
            "vpn": vpn,
            "apparmor": apparmor,
            "pid": pid if pid is not None else os.getpid(),
            "timestamp": datetime.now(UTC).isoformat(),
            "dns_backup": dns_backup,
            "transport_port": transport_port,
            "dns_port": dns_port,
            "allow_root": allow_root,
            "lan_bypass": lan_bypass,
            "interface": interface,
            "bypass_users": bypass_users if bypass_users is not None else [],
            "bypass_groups": bypass_groups if bypass_groups is not None else [],
            "use_bridges": use_bridges,
            "bridge_file": bridge_file,
            "bridges": bridges if bridges is not None else [],
            "external_daemon": external_daemon,
            "no_ipv6": no_ipv6,
            "tor_uid": tor_uid,
            "table_fingerprint": table_fingerprint,
        }
        _write_lock_file(data)
        # Only a newly published session can supersede restore-all intent.
        (LOCK_DIR / "stopping.json").unlink(missing_ok=True)
    except OSError as e:
        raise StateError(f"Failed to write session lock file: {e}")


def _write_lock_file(data: dict[str, Any], *, path: Path | None = None) -> None:
    """Atomically write the session lock *data* to *path* (default ``LOCK_PATH``).

    Written to a temporary file in ``/run/ttp`` and renamed into place. Mode
    0640, group ``ttp-watchdog`` when that account exists: the watchdog reads
    the lock to learn its session, and nobody else may.
    """
    ensure_runtime_dir()
    fd, temporary = tempfile.mkstemp(prefix=".session-", dir=LOCK_DIR)
    try:
        # The watchdog reads this file to learn the session it is monitoring;
        # it never writes it. Group-read for ttp-watchdog, nothing for others.
        gid = _watchdog_gid()
        if gid is not None:
            os.fchown(fd, 0, gid)
            os.fchmod(fd, 0o640)
        else:
            os.fchmod(fd, 0o600)
        with open(fd, "w", encoding="utf-8", closefd=False) as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        os.replace(temporary, path or LOCK_PATH)
    finally:
        os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def update_lock_keys(**kwargs: Any) -> None:
    """Update specific keys in the existing lock file, preserving other keys.

    If no lock file exists, this raises a StateError.
    """
    data = read_lock()
    if data is None:
        raise StateError("No active TTP session found to update.")
    data.update(kwargs)
    try:
        _write_lock_file(data)
    except OSError as e:
        raise StateError(f"Failed to update session lock file: {e}")


def read_lock(*, strict: bool = False) -> dict[str, Any] | None:
    """Read and return the lock data, or ``None`` if no lock exists."""
    try:
        data = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
        if strict:
            raise StateError("Session lock is not an object")
        return None
    except FileNotFoundError:
        return None
    except PermissionError as exc:
        # /run/ttp is root:ttp-watchdog 0750 once any session has run, so a
        # normal user lands here whether or not a session is active. That is
        # not "no session", and not a damaged lock either: say what to do.
        if strict:
            raise StateError(
                f"The session state in {LOCK_DIR} is readable only by root. Run this command with sudo."
            ) from exc
        return None
    except (json.JSONDecodeError, OSError) as exc:
        if strict:
            raise StateError("Cannot read the session intent") from exc
        return None


def delete_lock() -> None:
    """Remove the lock file if it exists."""
    LOCK_PATH.unlink(missing_ok=True)


def write_stop_marker(session_id: str) -> None:
    """Root-owned intent retained after deleting the session lock during stop."""
    _write_lock_file({"session_id": session_id}, path=LOCK_DIR / "stopping.json")


def stop_was_requested(session_id: str) -> bool:
    """Return True if the explicit-stop marker names *session_id* or every session (``*``).

    Raises :class:`StateError` if the marker exists but cannot be read or is invalid.
    """
    try:
        payload = json.loads((LOCK_DIR / "stopping.json").read_text())
        if not isinstance(payload, dict) or not isinstance(payload.get("session_id"), str):
            raise StateError("Invalid explicit-stop marker")
        return payload["session_id"] in (session_id, "*")
    except FileNotFoundError:
        return False
    except (OSError, ValueError) as exc:
        raise StateError("Explicit-stop intent is unreadable") from exc
