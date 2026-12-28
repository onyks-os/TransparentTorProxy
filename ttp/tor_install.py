# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Tor readiness checking and orchestration module.

This module enforces a strict NO AUTO-INSTALL policy. TTP will never attempt
to install system packages automatically. If Tor or required pluggable transport
helpers are missing, TTP displays distro-specific package guidance and official
documentation links, then exits with status code 1. Nothing is installed.
"""

from __future__ import annotations

import logging
import shutil
from collections.abc import Callable
from typing import Any, Optional

import typer
from rich.panel import Panel

from ttp.exceptions import TorError
from ttp.paths import resolve_optional
from ttp.selinux import (
    remove_selinux_module as remove_selinux_module,
)
from ttp.selinux import (
    setup_selinux_if_needed as setup_selinux_if_needed,
)
from ttp.tor_config import (
    PT_MAP as PT_MAP,
)
from ttp.tor_config import (
    TOR_CACHE_DIR as TOR_CACHE_DIR,
)
from ttp.tor_config import (
    TOR_RUNTIME_DIR as TOR_RUNTIME_DIR,
)
from ttp.tor_config import (
    _build_torrc_content as _build_torrc_content,
)
from ttp.tor_config import (
    generate_torrc as generate_torrc,
)
from ttp.tor_detect import detect_tor
from ttp.tor_service import (
    TTP_SERVICE_NAME as TTP_SERVICE_NAME,
)
from ttp.tor_service import (
    TTP_SERVICE_PATH as TTP_SERVICE_PATH,
)
from ttp.tor_service import (
    _build_service_unit_content as _build_service_unit_content,
)
from ttp.tor_service import (
    _write_service_unit as _write_service_unit,
)
from ttp.tor_service import (
    start_tor_service as start_tor_service,
)
from ttp.tor_service import (
    stop_tor_service as stop_tor_service,
)

logger = logging.getLogger("ttp")


def _get_distro_install_command(
    pkg_debian: str,
    pkg_fedora: str,
    pkg_arch: str | None = None,
    pkg_suse: str | None = None,
) -> str:
    """Return the recommended package installation command for the active Linux distribution.

    Args:
        pkg_debian: Package name on Debian/Ubuntu systems.
        pkg_fedora: Package name on Fedora/RHEL systems.
        pkg_arch: Package name on Arch Linux systems (defaults to pkg_debian).
        pkg_suse: Package name on openSUSE systems (defaults to pkg_debian).

    Returns:
        str: The command, or an empty string if the distribution's package name is empty.
    """
    if shutil.which("apt-get") or shutil.which("apt"):
        command, package = "sudo apt install", pkg_debian
    elif shutil.which("dnf"):
        command, package = "sudo dnf install", pkg_fedora
    elif shutil.which("pacman"):
        command, package = "sudo pacman -S", pkg_debian if pkg_arch is None else pkg_arch
    elif shutil.which("zypper"):
        command, package = "sudo zypper install", pkg_debian if pkg_suse is None else pkg_suse
    else:
        fedora = f"   # or: sudo dnf install {pkg_fedora}" if pkg_fedora else ""
        return f"sudo apt install {pkg_debian}{fedora}"
    return f"{command} {package}" if package else ""


def ensure_pluggable_transports(required_transports: list[str]) -> None:
    """Verify that required pluggable transport helper binaries are installed.

    If any required binary is missing, displays distro package guidance and a link
    to TTP's bridges guide, then exits with status code 1. Nothing is installed.

    Args:
        required_transports: List of pluggable transport names (e.g. ``["obfs4", "snowflake"]``).

    Raises:
        typer.Exit: With exit code 1 if any transport binary is missing or unsupported.
    """
    for pt in required_transports:
        pt = pt.lower()
        if pt not in PT_MAP:
            logger.error("Unsupported pluggable transport: '%s'", pt)
            from ttp.commands._common import _PREFIX, console

            console.print(f"{_PREFIX} [bold red]Unsupported pluggable transport: '{pt}'[/bold red]")
            raise typer.Exit(code=1)

        pt_info = PT_MAP[pt]
        binary = pt_info["binary"]

        if not resolve_optional(binary):
            cmd = _get_distro_install_command(
                pkg_debian=pt_info["apt-get"],
                pkg_fedora=pt_info["dnf"],
                pkg_arch=pt_info["pacman"],
                pkg_suse=pt_info["zypper"],
            )
            doc_url = "https://onyks-os.github.io/ttp/how-to/bridges/"
            advice = (
                f"[bold cyan]Recommended installation command:[/bold cyan]\n  [bold yellow]{cmd}[/bold yellow]"
                if cmd
                else "This distribution's repositories have no package for it."
            )

            msg = (
                f"[bold red]Pluggable transport helper binary '{binary}' (required for '{pt}') is missing.[/bold red]\n\n"
                f"{advice}\n\n"
                f"[bold cyan]TTP's guide to bridges:[/bold cyan]\n"
                f"  {doc_url}"
            )
            from ttp.commands._common import console

            console.print(Panel(msg, title="[bold red]Missing Dependency[/bold red]", expand=False))
            raise typer.Exit(code=1)


def _assert_is_tor_system_account(tor_user: str) -> None:
    """Refuse to run managed Tor as anything but a dedicated system account.

    Defence in depth behind ``_detect_tor_user``: this account drives
    root-privileged chowns of Tor's runtime and data directories, the torrc
    ``User`` directive the daemon obeys, and the firewall's cleartext
    exemption. An ordinary login account in any of those places is a
    misidentification, not a configuration.
    """
    import pwd

    from ttp.tor_detect import TOR_ACCOUNTS

    if tor_user not in TOR_ACCOUNTS:
        raise TorError(
            f"Refusing to run managed Tor as '{tor_user}': it is not one of the "
            f"distributions' Tor accounts ({', '.join(TOR_ACCOUNTS)})."
        )
    try:
        entry = pwd.getpwnam(tor_user)
    except KeyError:
        raise TorError(f"Detected Tor user '{tor_user}' does not exist on this system.")
    if entry.pw_uid == 0 or entry.pw_uid >= 1000:
        raise TorError(
            f"Refusing to run managed Tor as '{tor_user}' (UID {entry.pw_uid}): "
            "the Tor account must be a dedicated system account."
        )


def ensure_tor_ready(
    transport_port: int = 9041,
    dns_port: int = 9054,
    use_bridges: bool = False,
    bridges: Optional[list[str]] = None,
    disable_ipv6: bool = False,
    before_start: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Ensure Tor is installed and start it via the dedicated systemd service.

    Enforces a strict NO AUTO-INSTALL policy. If Tor or required helper binaries are missing,
    displays distro-aware installation guidance and exits with status code 1.

    Args:
        transport_port: Local TCP port for Tor TransPort redirection.
        dns_port: Local UDP/TCP port for Tor DNSPort redirection.
        use_bridges: If True, enables Pluggable Transport bridges.
        bridges: Optional list of bridge configuration strings.
        disable_ipv6: If True, forces IPv6 client routing off.

    Returns:
        dict[str, Any]: Dictionary containing detected Tor installation metadata.

    Raises:
        typer.Exit: With exit code 1 if Tor binary is not installed on the system.
    """
    info = detect_tor(transport_port=transport_port, dns_port=dns_port)

    if not info["is_installed"]:
        cmd = _get_distro_install_command(pkg_debian="tor", pkg_fedora="tor")
        doc_url = "https://community.torproject.org/onion-services/setup/install/"

        msg = (
            "[bold red]Tor daemon ('tor') is not installed on this system.[/bold red]\n\n"
            "[bold cyan]Recommended installation command:[/bold cyan]\n"
            f"  [bold yellow]{cmd}[/bold yellow]\n\n"
            "[bold cyan]Official Tor Project Installation Guide:[/bold cyan]\n"
            f"  {doc_url}"
        )
        from ttp.commands._common import console

        console.print(Panel(msg, title="[bold red]Missing Tor Dependency[/bold red]", expand=False))
        raise typer.Exit(code=1)

    tor_user = info.get("tor_user", "debian-tor")
    _assert_is_tor_system_account(tor_user)

    # If bridges are requested, ensure the corresponding pluggable transports are installed
    if use_bridges and bridges:
        required_transports = []
        for b in bridges:
            parts = b.split()
            if parts:
                first_word = parts[0].lower()
                if first_word in PT_MAP and first_word not in required_transports:
                    required_transports.append(first_word)
        if required_transports:
            ensure_pluggable_transports(required_transports)

    if before_start is not None:
        before_start(tor_user)

    # Start Tor via the dedicated ttp-tor service
    confinement = start_tor_service(
        tor_user,
        transport_port=transport_port,
        dns_port=dns_port,
        use_bridges=use_bridges,
        bridges=bridges,
        disable_ipv6=disable_ipv6,
    )

    if isinstance(confinement, dict):
        info["apparmor"] = confinement
    return info
