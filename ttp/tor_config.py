# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Tor configuration and torrc generation module."""

from __future__ import annotations

import contextlib
import grp
import logging
import os
import pwd
from pathlib import Path
from typing import Optional

from ttp.paths import resolve_optional
from ttp.virtual_addresses import VIRTUAL_IPV4, VIRTUAL_IPV6

# Runtime paths (volatile, stored on tmpfs)
TOR_RUNTIME_DIR = Path("/run/tor/ttp")

# Persistent cache for Tor Entry Guards. This is the only path
# that survives reboots, reducing bootstrap from ~30s to ~3s.
TOR_CACHE_DIR = Path("/var/lib/tor/ttp")

logger = logging.getLogger("ttp")

# The package that installs each helper. Empty: the distribution's repositories have
# no package with that program (checked 2026-12-28).
PT_MAP = {
    "obfs4": {
        "binary": "obfs4proxy",
        "apt-get": "obfs4proxy",
        "dnf": "obfs4",
        "pacman": "",
        "zypper": "obfs4",
    },
    "meek_lite": {
        "binary": "obfs4proxy",
        "apt-get": "obfs4proxy",
        "dnf": "obfs4",
        "pacman": "",
        "zypper": "obfs4",
    },
    "snowflake": {
        "binary": "snowflake-client",
        "apt-get": "snowflake-client",
        "dnf": "",
        "pacman": "",
        "zypper": "",
    },
}


def _write_private(path: Path, content: str, owner: str) -> None:
    """
    Write *content* to *path* as a new file only *owner* can read, with no window.

    ``write_text`` followed by ``chmod`` leaves the file world-readable for the
    time between the two calls. A torrc is not innocuous in that window: with
    bridges configured it carries the obfs4 certificate, which identifies the
    bridge the user chose to reach. Opening with the mode already set closes
    the gap.

    The directory belongs to the Tor account, which can replace the old file
    with a link to any file root may write. So the old name is unlinked and a
    new file created exclusively, without following links, relative to the
    directory opened without following links: a link planted in the gap
    makes the creation fail instead of redirecting root's write. The owner is
    set through the descriptor for the same reason, and after the content: an
    account that does not exist leaves the file to root.
    """
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path.name, dir_fd=dir_fd)
        fd = os.open(
            path.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
    finally:
        os.close(dir_fd)
    try:
        os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    # fdopen takes ownership of the descriptor; closing the handle closes it.
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
        handle.flush()
        with contextlib.suppress(KeyError):
            os.fchown(handle.fileno(), pwd.getpwnam(owner).pw_uid, -1)


def _give_dir_to_tor(path: Path, tor_user: str, *, with_group: bool) -> None:
    """
    Make *path* a 0700 directory owned by *tor_user*, never through a symlink.

    The Tor account owns the directories that hold these paths, so it can put
    a symlink in place of one between two runs. Root then changing the path by
    name would hand an arbitrary target (``/etc/systemd/system``, say) to that
    account. The directory is opened with ``O_NOFOLLOW`` and changed through
    the descriptor, so a symlink fails the open and nothing else is touched.
    An account that does not exist leaves the owner as it is.
    """
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            uid = pwd.getpwnam(tor_user).pw_uid
        except KeyError:
            uid = -1
        gid = -1
        if with_group and uid != -1:
            try:
                gid = grp.getgrnam(tor_user).gr_gid
            except KeyError:
                pass
        if uid != -1:
            try:
                os.fchown(fd, uid, gid)
            except OSError:
                pass
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _build_torrc_content(
    tor_user: str,
    transport_port: int,
    dns_port: int,
    use_bridges: bool,
    bridges: list[str] | None,
    ipv6_avail: bool,
) -> str:
    """Build and return the string content for the volatile torrc file.

    This is a **pure function** with no side-effects, used to generate
    the torrc configuration dynamically based on the input options.

    Args:
        tor_user: System user running the Tor daemon.
        transport_port: Local TCP port for Tor TransPort redirection.
        dns_port: Local UDP/TCP port for Tor DNSPort redirection.
        use_bridges: If True, enables Tor bridges.
        bridges: Optional list of bridge configuration strings.
        ipv6_avail: Whether IPv6 is enabled and supported on loopback.

    Returns:
        str: Rendered torrc configuration content.
    """
    lines = [
        "# Generated by TTP: runtime volatile config",
        f"VirtualAddrNetworkIPv4 {VIRTUAL_IPV4}",
        "AutomapHostsOnResolve 1",
        f"TransPort {transport_port}",
        f"DNSPort {dns_port}",
        "SocksPort 0",
        "ControlSocket /run/tor/ttp/control.sock",
        "ControlSocketsGroupWritable 1",
        "CookieAuthentication 1",
        f"CookieAuthFile {TOR_RUNTIME_DIR / 'auth_cookie'}",
        "CookieAuthFileGroupReadable 1",
        "ClientUseIPv4 1",
    ]

    if ipv6_avail:
        lines.extend(
            [
                f"TransPort [::1]:{transport_port}",
                f"DNSPort [::1]:{dns_port}",
                "ClientUseIPv6 1",
                f"VirtualAddrNetworkIPv6 {VIRTUAL_IPV6}",
            ]
        )
    else:
        lines.append("ClientUseIPv6 0")

    lines.extend(
        [
            f"DataDirectory {TOR_CACHE_DIR}",
        ]
    )
    # Keep DNS on Tor's DNSPort: the canary turns Firefox's default DoH off,
    # and the common DoH resolvers map to nowhere.
    for domain in (
        "use-application-dns.net",  # Firefox canary
        "cloudflare-dns.com",
        "dns.google",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.adguard.com",
    ):
        lines.append(f"MapAddress {domain} 0.0.0.0")

    if use_bridges and bridges:
        lines.append("UseBridges 1")
        required_transports = []
        for b in bridges:
            parts = b.split()
            if parts:
                first_word = parts[0].lower()
                if first_word in PT_MAP and first_word not in required_transports:
                    required_transports.append(first_word)

        for pt in required_transports:
            binary = PT_MAP[pt]["binary"]
            # This path is written into torrc and Tor then *executes* it, so it
            # must come from the trusted lookup rather than from $PATH - a
            # PATH-derived value here would let a caller choose the program Tor
            # runs as the pluggable transport.
            binary_path = resolve_optional(binary)
            if binary_path:
                lines.append(f"ClientTransportPlugin {pt} exec {binary_path}")
            else:
                lines.append(f"ClientTransportPlugin {pt} exec /usr/bin/{binary}")

        for b in bridges:
            # Defence in depth: this writer is reached by several callers and
            # must not depend on an upstream validator. A value spanning lines
            # would become extra directives in the config of the Tor daemon
            # that carries every connection on the host.
            # A trailing backslash continues the line in Tor's parser.
            if any(ch in b for ch in "\n\r\v\f\x00") or b.endswith("\\"):
                raise ValueError(
                    "Bridge value contains a line separator or ends in a backslash; refusing to write torrc"
                )
            lines.append(f"Bridge {b}")

    # No `User` directive: ttp-tor.service starts Tor as its account directly
    # (User= in the unit), so there is no root process for Tor to drop from.

    return "\n".join(lines) + "\n"


def generate_torrc(
    tor_user: str,
    transport_port: int = 9041,
    dns_port: int = 9054,
    use_bridges: bool = False,
    bridges: Optional[list[str]] = None,
    disable_ipv6: bool = False,
) -> Path:
    """Generate a volatile ``torrc`` in ``/run/tor/ttp/torrc``.

    The ``DataDirectory`` points to the persistent cache (``/var/lib/tor/ttp``)
    so that Entry Guards are preserved across runs for fast bootstrapping.

    Args:
        tor_user: Username running the Tor process.
        transport_port: Local TCP port for Tor TransPort redirection.
        dns_port: Local UDP/TCP port for Tor DNSPort redirection.
        use_bridges: If True, configures Tor to route via Pluggable Transports.
        bridges: Optional list of bridge lines (e.g. ``["obfs4 ...", "snowflake ..."]``).
        disable_ipv6: If True, forces IPv6 client routing off.

    Returns:
        Path: Absolute path to the generated ``torrc`` file.
    """
    # mkdir's mode is filtered by the invoking root's umask.  A new /run/tor
    # must remain searchable by the service account; the child carrying the
    # configuration and cookie remains private.  Leave existing distro-owned
    # parents alone.
    if not TOR_RUNTIME_DIR.parent.exists():
        TOR_RUNTIME_DIR.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(TOR_RUNTIME_DIR.parent, 0o755)
    _give_dir_to_tor(TOR_RUNTIME_DIR, tor_user, with_group=True)

    # The distribution's Tor data directory (/var/lib/tor), parent of the
    # persistent cache, belongs to the Tor account on every distribution; the
    # unit's ExecStartPre gives it the same owner.
    TOR_CACHE_DIR.parent.parent.mkdir(parents=True, exist_ok=True)
    _give_dir_to_tor(TOR_CACHE_DIR.parent, tor_user, with_group=True)

    # Persistent cache directory must be fixed on every run
    _give_dir_to_tor(TOR_CACHE_DIR, tor_user, with_group=False)

    from ttp.tor_detect import is_ipv6_supported

    ipv6_avail = is_ipv6_supported() and not disable_ipv6

    torrc_content = _build_torrc_content(
        tor_user=tor_user,
        transport_port=transport_port,
        dns_port=dns_port,
        use_bridges=use_bridges,
        bridges=bridges,
        ipv6_avail=ipv6_avail,
    )

    torrc_path = TOR_RUNTIME_DIR / "torrc"
    _write_private(torrc_path, torrc_content, tor_user)
    logger.info("Generated runtime torrc at %s", torrc_path)
    return torrc_path
