"""Inbound sessions that ``ttp start`` would cut (#329).

``filter_out`` accepts no packet in the reply direction: the replies of a
service on this host to a connection that someone else opened leave only if
an exemption accepts their destination. With the LAN bypass closed (the
default) that cuts every inbound session, and from a public address it
already did. Accepting replies instead would let a local process answer, in
cleartext, a flow its own server started from outside: rejected.

So ``ttp start`` refuses when it runs inside the remote session it would
cut, and lists the other inbound connections it is about to cut.

nft's ``meta skuid`` is the owner of the socket's file, set by the process
that accepted the connection: sshd accepts as root, so an SSH session
survives with --allow-root whatever account logged in, and
--split-tunnel-user or --split-tunnel-group never keep it. For other servers the account is not known
here, so with any such exemption the list says the connections may be cut.
"""

from __future__ import annotations

import ipaddress
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

#: The destinations the LAN bypass exempts (firewall/builder.py).
LAN_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")
)

_PROC = Path("/proc")
_SSHD = ("sshd", "sshd-session")
_MAX_DEPTH = 64


@dataclass(frozen=True)
class RemotePeer:
    """The remote session this command runs in. *address* is None when unknown."""

    address: str | None
    via: str


def _status(pid: int, proc: Path) -> tuple[str, int] | None:
    """Return the process name and parent PID of *pid* from ``/proc``, or ``None`` if it cannot be read."""
    try:
        text = (proc / str(pid) / "status").read_text()
    except OSError:
        return None
    fields = dict(line.split(":\t", 1) for line in text.splitlines() if ":\t" in line)
    try:
        return fields.get("Name", "").strip(), int(fields.get("PPid", "0"))
    except ValueError:
        return None


def _ssh_connection(pid: int, proc: Path) -> str | None:
    """Return the ``SSH_CONNECTION`` value from the environment of *pid*, or ``None`` if absent or unreadable."""
    try:
        raw = (proc / str(pid) / "environ").read_bytes()
    except OSError:
        return None
    for item in raw.split(b"\0"):
        if item.startswith(b"SSH_CONNECTION="):
            return item.split(b"=", 1)[1].decode(errors="replace")
    return None


def _peer_of(connection: str) -> str | None:
    """Return the client address (first field) of an ``SSH_CONNECTION`` value, without any ``%scope``; ``None`` if not an IP."""
    parts = connection.split()
    if not parts:
        return None
    try:
        return str(ipaddress.ip_address(parts[0].split("%", 1)[0]))
    except ValueError:
        return None


def remote_peer(
    environ: Mapping[str, str] | None = None, pid: int | None = None, proc: Path = _PROC
) -> RemotePeer | None:
    """Return the SSH peer this process runs under, or None for a local session.

    ``sudo`` usually drops ``SSH_CONNECTION``, so the ancestors are read too:
    their environment (root can read it) and whether one of them is sshd.
    """
    connection = (os.environ if environ is None else environ).get("SSH_CONNECTION")
    if connection:
        return RemotePeer(_peer_of(connection), "SSH_CONNECTION")
    current = os.getpid() if pid is None else pid
    for _ in range(_MAX_DEPTH):
        if current <= 1:
            return None
        status = _status(current, proc)
        if status is None:
            return None
        name, parent = status
        connection = _ssh_connection(current, proc)
        if connection:
            return RemotePeer(_peer_of(connection), "SSH_CONNECTION of an ancestor")
        if name in _SSHD:
            return RemotePeer(None, f"{name} ancestor process")
        current = parent
    return None


def is_lan(address: str) -> bool:
    """Return True if *address* is in one of the networks the LAN bypass exempts (RFC 1918, link-local, ULA)."""
    ip = ipaddress.ip_address(address)
    return any(ip.version == net.version and ip in net for net in LAN_NETWORKS)


def is_loopback(address: str) -> bool:
    """Return True if *address* is a loopback address."""
    return ipaddress.ip_address(address).is_loopback


def survives(address: str, *, lan_bypass: bool, ipv6_blocked: bool) -> bool:
    """Whether replies to *address* still leave once the session is up."""
    ip = ipaddress.ip_address(address)
    if ip.is_loopback:
        return True
    if ip.version == 6 and ipv6_blocked:
        return False
    return lan_bypass and is_lan(address)


def refusal(peer: RemotePeer, *, lan_bypass: bool, ipv6_blocked: bool) -> str | None:
    """The reason to refuse ``ttp start`` inside *peer*'s session, or None to go on."""
    if peer.address is None:
        return (
            f"This command runs in a remote session ({peer.via}) whose peer address is unknown, and "
            "TTP would cut it. Start TTP from a local console."
        )
    if survives(peer.address, lan_bypass=lan_bypass, ipv6_blocked=ipv6_blocked):
        return None
    if is_lan(peer.address):
        hint = "add --lan-bypass to keep LAN sessions"
        if ipaddress.ip_address(peer.address).version == 6 and ipv6_blocked:
            hint += ", and --ipv6 for an IPv6 peer"
        return (
            f"This command runs in a remote session from {peer.address}, on the local network, and TTP "
            f"would cut it: {hint}, or start TTP from a local console."
        )
    return (
        f"This command runs in a remote session from {peer.address}, a public address. TTP cannot keep "
        "it: replies to inbound connections never leave outside Tor. Start TTP from a local console."
    )


def _sockets(path: Path) -> list[tuple[str, int, str, int, str]]:
    """Rows of /proc/net/tcp{,6}: (local, port, remote, port, state)."""
    try:
        lines = path.read_text().splitlines()[1:]
    except OSError:
        return []
    rows = []
    for line in lines:
        fields = line.split()
        if len(fields) < 4:
            continue
        try:
            local, lport = fields[1].split(":")
            remote, rport = fields[2].split(":")
            rows.append((_address(local), int(lport, 16), _address(remote), int(rport, 16), fields[3]))
        except ValueError:
            continue
    return rows


def _address(hexed: str) -> str:
    """Decode an address from ``/proc/net/tcp*`` hex, where the kernel prints each 32-bit word in host byte order."""
    raw = bytes.fromhex(hexed)
    # The kernel prints each 32-bit word in host byte order.
    if sys.byteorder == "little":
        raw = b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4))
    return str(ipaddress.ip_address(raw))


_LISTEN, _ESTABLISHED = "0A", "01"


def inbound_connections(proc: Path = _PROC) -> list[tuple[int, str, int]]:
    """Established TCP connections to a listening port of this host, from a non-loopback peer.

    Returns (local port, peer address, peer port), sorted. An IPv4-mapped
    IPv6 peer is reported as IPv4.
    """
    rows = _sockets(proc / "net" / "tcp") + _sockets(proc / "net" / "tcp6")
    listening = {lport for _, lport, _, _, st in rows if st == _LISTEN}
    found = set()
    for _, lport, remote, rport, st in rows:
        if st != _ESTABLISHED or lport not in listening:
            continue
        ip = ipaddress.ip_address(remote)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if ip.is_loopback:
            continue
        found.add((lport, str(ip), rport))
    return sorted(found)
