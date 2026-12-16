# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""System inspection - Read-only detection of Tor and OS state.

This module provides non-destructive system inspection functions to
determine if Tor is installed, configured, and running. It also
identifies distribution-specific details like the Tor user.

DESIGN PRINCIPLE:
- This module must be READ-ONLY.
- It should never modify the system state (use tor_install.py for that).
- It returns descriptive dictionaries used by other modules to make decisions.

OS-LEVEL HELPERS NOTE:
Functions that detect OS properties (SELinux, Fedora family, firewalld,
IPv6 support) have been consolidated in ``system_info.py``.  They are
re-exported here for backward compatibility.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

from ttp.paths import resolve, resolve_optional

# Volatile runtime config path
TORRC_PATH = Path("/run/tor/ttp/torrc")

#: The Tor account's name on the distributions TTP supports, in lookup order.
TOR_ACCOUNTS = ("debian-tor", "toranon", "tor", "_tor")


def _check_installed() -> bool:
    """Return ``True`` if a trusted ``tor`` binary is installed.

    Deliberately not ``shutil.which``: that consults ``$PATH``, so a caller could
    make TTP believe Tor is installed by putting anything named ``tor`` on it -
    and the answer feeds decisions about a privacy session.
    """
    return resolve_optional("tor") is not None


def _get_version() -> str:
    """Return the Tor version string, or ``""`` if unavailable."""
    tor_bin = resolve_optional("tor")
    if not tor_bin:
        return ""
    try:
        result = subprocess.run(
            [tor_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        # Output looks like: "Tor version 0.4.8.10."
        match = re.search(r"Tor version ([\d]+(?:\.[\d]+)*)", result.stdout)
        return match.group(1) if match else ""
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def _check_running() -> bool:
    """Return ``True`` if a tor process is currently running."""
    try:
        result = subprocess.run(
            [resolve("pgrep"), "-x", "tor"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def _check_config(
    torrc_path: Path | None = None,
    transport_port: int | None = None,
    dns_port: int | None = None,
) -> bool:
    """Return ``True`` if *torrc* contains ``TransPort <port>``, ``DNSPort <port>``, and a ``ControlSocket``."""
    if torrc_path is None:
        torrc_path = TORRC_PATH
    try:
        content = torrc_path.read_text(encoding="utf-8")
    except OSError:
        return False

    if transport_port is None or dns_port is None:
        from ttp import state

        lock = state.read_lock()
        if lock:
            if transport_port is None:
                transport_port = lock.get("transport_port", 9041)
            if dns_port is None:
                dns_port = lock.get("dns_port", 9054)
        else:
            if transport_port is None:
                transport_port = 9041
            if dns_port is None:
                dns_port = 9054

    has_transport = bool(re.search(rf"^\s*TransPort\s+{transport_port}\b", content, re.MULTILINE))
    has_dnsport = bool(re.search(rf"^\s*DNSPort\s+{dns_port}\b", content, re.MULTILINE))
    has_control = bool(re.search(r"^\s*ControlSocket\s+", content, re.MULTILINE))
    return has_transport and has_dnsport and has_control


def _detect_tor_user() -> str:
    """Return the system user that Tor runs as.

    Detection order:

    1. **Live process** - ``ps`` the running ``tor`` process and read
       its owner, kept only when it is one of ``TOR_ACCOUNTS``.
    2. **``/etc/passwd``** - scan for well-known names as a static
       fallback when Tor is not running yet.
    3. Hard fallback to ``"tor"``.
    """
    # 1. Check the running process - but bind the match to the trusted binary,
    #    not to the process name. The kernel ``comm`` field is set from the
    #    basename of the file passed to execve, so any local user can hold a
    #    process with comm=="tor" simply by copying a binary to a file of that
    #    name. The account this function returns receives the firewall's
    #    cleartext exemption, the torrc ``User`` directive and ownership of
    #    Tor's runtime and data directories, so a name is not enough evidence.
    #    ``_check_installed`` already refuses to identify the tor binary by
    #    PATH name for the same reason; this uses the same resolved path.
    #    Ask for the pid too, and trust a row only when /proc/<pid>/exe is
    #    that binary.
    trusted_bin = resolve_optional("tor")
    if trusted_bin:
        real_tor = os.path.realpath(trusted_bin)
        try:
            result = subprocess.run(
                [resolve("ps"), "-eo", "pid,user:32,comm"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            for line in result.stdout.splitlines():
                parts = line.split(None, 2)
                if len(parts) != 3 or not parts[0].isdigit():
                    continue
                if parts[2].strip() != "tor":
                    continue
                try:
                    exe = os.path.realpath(f"/proc/{parts[0]}/exe")
                except OSError:
                    continue
                if exe != real_tor:
                    continue  # comm says 'tor', the executable says otherwise
                user = parts[1].strip()
                # The binary is world-executable, so any account can run it:
                # the owner of such a process is the Tor account only when it
                # is one of the distributions' Tor accounts. Any other owner
                # would get root-made chowns of Tor's directories and the
                # firewall's cleartext exemption.
                if user in TOR_ACCOUNTS:
                    return user
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

    # 2. Static fallback - known distro usernames.
    try:
        passwd = Path("/etc/passwd").read_text(encoding="utf-8")
        for user in TOR_ACCOUNTS:
            if re.search(rf"^{user}:", passwd, re.MULTILINE):
                return user
    except OSError:
        pass

    return "tor"


# ---------------------------------------------------------------------------
# OS-level helpers — now canonical in system_info.py; re-exported here for
# backward compatibility with any code that imports from tor_detect directly.
# ---------------------------------------------------------------------------

from ttp.system_info import (  # noqa: E402
    is_fedora_family,
    is_firewalld_active,
    is_ipv6_supported,
    is_selinux_enforcing,
    is_selinux_module_installed,
)


def detect_tor(
    transport_port: int | None = None,
    dns_port: int | None = None,
) -> dict[str, Any]:
    """Run all detection checks and return a summary dictionary.

    Returns
    -------
    dict with keys:
        ``is_installed``  - bool
        ``is_running``    - bool
        ``is_configured`` - bool
        ``tor_user``      - str  (``"debian-tor"`` or ``"tor"``)
        ``version``       - str  (e.g. ``"0.4.8.10"``, or ``""``)
        ``is_fedora``     - bool
        ``selinux``       - bool (True if Enforcing)
        ``ipv6_supported``- bool (True if IPv6 loopback is supported)
    """
    installed = _check_installed()
    return {
        "is_installed": installed,
        "is_running": _check_running() if installed else False,
        "is_configured": _check_config(transport_port=transport_port, dns_port=dns_port) if installed else False,
        "tor_user": _detect_tor_user(),
        "version": _get_version() if installed else "",
        "is_fedora": is_fedora_family(),
        "selinux": is_selinux_enforcing(),
        "selinux_module": is_selinux_module_installed(),
        "firewalld": is_firewalld_active(),
        "ipv6_supported": is_ipv6_supported(),
    }
