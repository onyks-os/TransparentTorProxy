# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Port probing utilities for CLI pre-flight checks.

Provides low-level socket-based helpers to determine whether TCP/UDP ports
are in use or actively listening on localhost, and to resolve the UID of the
process owning a given port from ``/proc/net/tcp``.
"""

from __future__ import annotations


def is_port_in_use(port: int) -> bool:
    """Return True if the port is already in use (bound) on localhost (IPv4/IPv6)."""
    import errno
    import socket

    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        try:
            with socket.socket(socket.AF_INET, kind) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", port))
        except OSError:
            return True

    # IPv6 may be disabled, so only "address in use" counts there.
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        try:
            with socket.socket(socket.AF_INET6, kind) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("::1", port))
        except OSError as e:
            if e.errno == errno.EADDRINUSE:
                return True

    return False


def is_port_listening_tcp(port: int) -> bool:
    """Return True if a service is actively listening on localhost TCP port."""
    import socket

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            s.connect(("127.0.0.1", port))
            return True
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            s.connect(("::1", port))
            return True
    except OSError:
        pass
    return False


def is_port_listening_udp(port: int) -> bool:
    """Return True if a service has bound the localhost UDP port."""
    import errno
    import socket

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", port))
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            return True
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", port))
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            return True
    return False


def get_uid_from_port(target_port: int) -> int | None:
    """Find the socket owner UID for target_port TCP_LISTEN from /proc/net/tcp."""
    return _owner_of(target_port, ("/proc/net/tcp", "/proc/net/tcp6"), "0A")


def get_uid_from_udp_port(target_port: int) -> int | None:
    """Find the owner UID of the UDP socket bound to target_port from /proc/net/udp."""
    return _owner_of(target_port, ("/proc/net/udp", "/proc/net/udp6"), "07")


def _owner_of(target_port: int, proc_files: tuple[str, ...], socket_state: str) -> int | None:
    """Return the uid owning a socket on *target_port* in *socket_state* (hex, e.g. ``0A`` LISTEN), read from *proc_files*; ``None`` if none."""
    hex_port = f"{target_port:04X}"
    for proc_file in proc_files:
        try:
            with open(proc_file) as f:
                next(f)
                for line in f:
                    parts = line.split()
                    if len(parts) >= 8:
                        local_address = parts[1]
                        if local_address.endswith(f":{hex_port}") and parts[3] == socket_state:
                            return int(parts[7])
        except (FileNotFoundError, PermissionError):
            continue
    return None
