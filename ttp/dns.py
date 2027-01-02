# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""DNS Management Module - Handles routing DNS queries through Tor.

This module implements a stateless, Kernel-level DNS redirection strategy
using a `mount --bind` overlay on `/etc/resolv.conf`.
"""

from __future__ import annotations

import logging
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

from ttp.exceptions import DNSError
from ttp.paths import resolve

logger = logging.getLogger("ttp")

RESOLV_CONF = Path("/etc/resolv.conf")
RUNTIME_RESOLV = Path("/run/ttp/resolv.conf")


def detect_active_interface() -> str | None:
    """The interface of the default route, or None when there is none.

    Only recorded in the session, for diagnostics: TTP's DNS overlay and rules
    are system-wide and configure no particular interface.
    """
    try:
        result = subprocess.run(
            [resolve("ip"), "route", "show", "default"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        # Output example: "default via 192.168.1.1 dev eth0 proto dhcp..."
        parts = result.stdout.split()
        if "dev" in parts:
            return parts[parts.index("dev") + 1]
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, IndexError):
        pass
    return None


def _is_ttp_mount(target: str) -> bool:
    """Check if the mount point at *target* is a TTP DNS overlay mount."""
    try:
        # Bytes: any user can mount something, and its name need not be UTF-8 or
        # may hold characters that text mode takes for a space or a line end.
        with open("/proc/self/mountinfo", "rb") as f:
            for line in f:
                parts = line.split(b" ")
                if len(parts) >= 5 and parts[4] == os.fsencode(target) and b"ttp" in line:
                    return True
    except OSError:
        pass
    return False


def _is_mount_point(target: str) -> bool:
    """Check if *target* is an active mount point by inspecting ``/proc/mounts``."""
    try:
        # Bytes, for the reason given in _is_ttp_mount.
        with open("/proc/mounts", "rb") as f:
            for line in f:
                parts = line.split(b" ")
                if len(parts) >= 2 and parts[1] == os.fsencode(target):
                    return True
    except OSError:
        pass
    return False


def _clear_stale_mounts(target: str) -> None:
    """Iteratively unmount TTP overlay mounts on *target*."""
    for i in range(100):
        if not _is_ttp_mount(target):
            return
        logger.debug("Removing stale TTP mount layer %d on %s", i + 1, target)
        subprocess.run(
            [resolve("umount"), "-l", target],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )

    if _is_ttp_mount(target):
        logger.warning("Could not fully clear stale TTP mounts on %s after 100 attempts", target)


def _assert_is(path: Path, expected: os.stat_result) -> None:
    """Refuse *path* unless it still names the inode described by *expected*.

    ``lstat`` rather than ``stat``: a symlink that appeared where a regular
    file was must be rejected, not followed to whatever it points at.
    """
    try:
        now = os.lstat(str(path))
    except OSError as e:
        raise DNSError(f"{path} disappeared before it could be used: {e}") from e
    if (now.st_dev, now.st_ino) != (expected.st_dev, expected.st_ino):
        raise DNSError(f"{path} was replaced after it was written; refusing to use it.")
    if not stat.S_ISREG(now.st_mode) or now.st_nlink != 1:
        raise DNSError(f"{path} is no longer a private regular file; refusing to use it.")


def apply_dns(disable_ipv6: bool = False, dns_port: int = 9054) -> dict[str, Any]:
    """Apply Tor DNS settings using a Kernel-level overlay (mount --bind).

    If systemd-resolved is active, also writes a volatile drop-in configuration
    and restarts it via the ttp.dns_resolved module.

    Returns a dictionary containing backup data for restoration.
    """
    resolved_active = False
    try:
        from ttp import dns_resolved
        from ttp.system_info import is_ipv6_supported

        # Configure systemd-resolved if active
        resolved_active = dns_resolved.apply_resolved(dns_port=dns_port, disable_ipv6=disable_ipv6)

        nameservers = "nameserver 127.0.0.1\n"
        if is_ipv6_supported() and not disable_ipv6:
            nameservers += "nameserver ::1\n"

        # 1. Write the Tor resolver to /run/ttp/resolv.conf (volatile).
        #    O_NOFOLLOW refuses a symlink planted at this name outright: without
        #    it, root truncates and overwrites whatever the link points at, and
        #    restore_dns() unlinks this file at teardown, so the name is free
        #    between sessions and no race is needed to plant one.
        RUNTIME_RESOLV.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(
            str(RUNTIME_RESOLV),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o644,
        )
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise DNSError(f"{RUNTIME_RESOLV} is not a private regular file; refusing to use it.")
            os.write(fd, f"# Generated by TTP\n{nameservers}".encode())
            # os.open's mode is filtered by the invoking administrator's umask.
            # This inode becomes /etc/resolv.conf: every resolver client must
            # be able to read it, even though /run/ttp itself stays private.
            os.fchmod(fd, 0o644)
        finally:
            os.close(fd)

        # 2. Symlink check: resolve the real target for mount --bind
        target = RESOLV_CONF
        if os.path.islink(str(RESOLV_CONF)):
            target = Path(os.path.realpath(str(RESOLV_CONF)))

        # 3. Clear any stale mount stacks (idempotency guard)
        _clear_stale_mounts(str(target))

        # 4. Overlay via mount --bind (non-destructive).
        #    mount(8) resolves its source argument itself, in its own process,
        #    so the descriptor above cannot be handed to it: /proc/self/fd/<n>
        #    would name mount's file table, not ours. Instead, re-check by
        #    lstat that the name still denotes the exact inode just written --
        #    same device and inode, still a single-linked regular file -- and
        #    refuse if it does not. /run/ttp is root-owned, so nothing below
        #    root can substitute the entry in the interval this narrows.
        _assert_is(RUNTIME_RESOLV, st)
        subprocess.run(
            [resolve("mount"), "--bind", str(RUNTIME_RESOLV), str(target)],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )

        return {
            "mode": "overlay",
            "mount_target": str(target),
            "systemd_resolved": resolved_active,
        }
    except Exception as e:
        # Clean up any systemd-resolved drop-in if we failed during overlay setup
        if resolved_active:
            try:
                from ttp import dns_resolved

                dns_resolved.restore_resolved()
            except Exception:
                pass

        if isinstance(e, subprocess.CalledProcessError):
            raise DNSError(f"Command failed: {e.cmd} -> {e.stderr.strip()}") from e
        raise DNSError(f"Failed to apply DNS configuration: {e}") from e


def restore_dns(backup: object) -> bool:
    """Restore original system DNS settings by unmounting the overlay.

    If systemd-resolved was active on startup, also removes the volatile
    drop-in configuration and restarts it. Returns False when a step failed,
    so ``ttp stop`` does not report a teardown that left DNS broken.
    """
    restored = True
    # The backup comes from the session lock, which is state rather than a
    # trusted structure. A wrong type here used to raise out of do_stop after
    # the firewall was already destroyed, leaving the overlay mounted with no
    # way to clear it through ttp; and a falsy value made this a silent no-op
    # that still reported success. Derive the target instead of trusting it.
    if not isinstance(backup, dict):
        if backup:
            logger.warning("Ignoring malformed DNS backup of type %s", type(backup).__name__)
        backup = {}

    target = RESOLV_CONF
    if os.path.islink(str(RESOLV_CONF)):
        target = Path(os.path.realpath(str(RESOLV_CONF)))

    # 1. Unmount TTP DNS overlay first to restore the base /etc/resolv.conf file
    mount_target = backup.get("mount_target") or str(target)

    if _is_ttp_mount(mount_target):
        try:
            # Lazy unmount ensures immediate release even if busy
            subprocess.run(
                [resolve("umount"), "-l", mount_target],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            logger.info("Successfully unmounted DNS overlay on %s", mount_target)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
            err_msg = e.stderr.strip() if isinstance(e.stderr, str) and e.stderr else str(e)
            logger.warning("Failed to unmount DNS overlay on %s: %s", mount_target, err_msg)
            restored = False
    else:
        logger.debug("DNS target %s is not mounted, skipping unmount", mount_target)

    # 2. Handle systemd-resolved teardown second (so it reads the restored base resolv.conf).
    # The drop-in on disk counts as much as the record: without a session record
    # (`stop --restore-only`) it would otherwise keep all host DNS pointed at a
    # DNSPort that nothing owns once the table is gone.
    from ttp import dns_resolved

    if backup.get("systemd_resolved") or dns_resolved.RESOLVED_CONF_FILE.exists():
        try:
            dns_resolved.restore_resolved()
        except Exception as e:
            logger.warning("Failed to restore systemd-resolved: %s", e)
            restored = False

    # 3. Cleanup the ephemeral file to free tmpfs space
    try:
        if RUNTIME_RESOLV.exists():
            RUNTIME_RESOLV.unlink()
    except OSError as e:
        logger.debug("Failed to remove runtime resolv.conf: %s", e)
    return restored
