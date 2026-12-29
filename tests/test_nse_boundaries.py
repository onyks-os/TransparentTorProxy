# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Zero-leak suite, boundaries: egress through somebody else.

Scenarios E04 and E05 of docs/security/leak-testing-plan.md at the ruleset, in
both address families: a local program that relays for others, a container or VM
routed through this host, and one attached to the link beside it. Then the one
exception made for the link itself: IPv6 neighbour discovery (#406).

Three namespaces: a guest, the host with TTP's rules, and the WAN. The WAN
counts the packets that arrive, before its own routing and with no listener, so
a packet whose answer is lost still counts as one that left. Each absence stands
between two controls without rules that the same counter must see.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.nse_paths import ruleset
from tests.test_nse_rules import TOR_UID, _capture_ttp_ruleset, _exec_in_ns, _original_subprocess_run

pytestmark = [pytest.mark.nse, pytest.mark.real_binary_lookup]

GUEST, HOST, WAN = "ttpb_guest", "ttpb_host", "ttpb_wan"
PORT = 9999
PUBLIC = ["198.51.100.80", "2001:db8:80::80"]
#: Exempted by ``_capture_ttp_ruleset``: UID 1000 and GID 1000.
EXEMPT, ORDINARY = 1000, 1001

_COUNTER = f"""
table inet ttpb_seen {{
    counter probes {{ }}
    chain arriving {{
        type filter hook prerouting priority -300; policy accept;
        meta l4proto {{ tcp, udp }} th dport {PORT} counter name probes
    }}
}}
"""

#: Sends one datagram, or opens one connection, to a destination.
_SEND = """
import socket
def send(protocol, host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        try:
            s.connect((host, port)); s.send(b"probe")
        except OSError:
            pass  # refused or dropped: what left is counted on the far side
"""

_DIRECT = (
    _SEND
    + """
import os, sys
uid, protocol, host, port = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
os.setgroups([]); os.setgid(uid); os.setuid(uid)
send(protocol, host, port)
print("sent")
"""
)

#: A relay on loopback: *relay* listens, *client* asks, and the relay opens its own socket.
_RELAYED = (
    _SEND
    + """
import os, sys
def become(uid):
    os.setgroups([]); os.setgid(uid); os.setuid(uid)
relay, client, protocol, host, port = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5])
server = socket.create_server(("127.0.0.1", 0)); server.settimeout(5)
if os.fork() == 0:
    become(client)
    with socket.create_connection(server.getsockname(), timeout=3) as c:
        c.sendall(b"please")
    os._exit(0)
become(relay)
request, _ = server.accept()
assert request.recv(16) == b"please"
send(protocol, host, port)
print("sent")
"""
)


def _ip(*args: str) -> None:
    _original_subprocess_run(["ip", *args], check=True, capture_output=True, text=True, timeout=10)


def _ip_in(ns: str, *args: str) -> None:
    # Not `ip -n`: it mounts /sys, which a rootless container refuses.
    _exec_in_ns(ns, "ip", *args, check=True)


def _nft(ns: str, *args: str, text: str | None = None) -> str:
    done = _original_subprocess_run(
        ["nsenter", f"--net=/var/run/netns/{ns}", "nft", *args],
        input=text,
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return done.stdout


def _address(ns: str, iface: str, *addresses: str) -> None:
    for address in addresses:
        extra = ["nodad"] if ":" in address else []
        _ip_in(ns, "addr", "add", address, "dev", iface, *extra)
    _ip_in(ns, "link", "set", iface, "up")


def _gateway(ns: str, v4: str, v6: str) -> None:
    _ip_in(ns, "route", "add", "default", "via", v4)
    _ip_in(ns, "-6", "route", "add", "default", "via", v6)


@pytest.fixture
def sites() -> Iterator[None]:
    """The host and the WAN, joined by ``up0``; the guest is there and not yet attached."""
    names = (GUEST, HOST, WAN)
    made = []
    try:
        for name in names:
            _ip("netns", "add", name)
            made.append(name)
            _ip_in(name, "link", "set", "lo", "up")
        _ip("link", "add", "up0", "netns", HOST, "type", "veth", "peer", "wan0", "netns", WAN)
        _address(WAN, "wan0", "203.0.113.1/24", "2001:db8:5::1/64")
        for address in ("198.51.100.80/32", "2001:db8:80::80/128"):
            _ip_in(WAN, "addr", "add", address, "dev", "lo")
        _nft(WAN, "-f", "-", text=_COUNTER)
        yield
    finally:
        for name in made:
            _original_subprocess_run(["ip", "netns", "del", name], check=False, timeout=10)


def _host_on_uplink(iface: str = "up0") -> None:
    _address(HOST, iface, "203.0.113.5/24", "2001:db8:5::5/64")
    _gateway(HOST, "203.0.113.1", "2001:db8:5::1")


def _run(ns: str, script: str, *args: object) -> None:
    done = _exec_in_ns(ns, "python3", "-c", script, *map(str, args))
    assert done.returncode == 0 and done.stdout.split() == ["sent"], f"the probe did not run: {done.stderr}"


def _arrivals(probe: Callable[[], None]) -> int:
    """How many of *probe*'s packets reached the WAN."""
    _nft(WAN, "reset", "counters", "table", "inet", "ttpb_seen")
    probe()
    listed = json.loads(_nft(WAN, "-j", "list", "counters", "table", "inet", "ttpb_seen"))
    return next(item["counter"]["packets"] for item in listed["nftables"] if "counter" in item)


def _leaves(probe: Callable[[], None], rules: str) -> bool:
    """Whether *probe* reaches the WAN with *rules* on the host, between two open controls."""

    _nft(HOST, "flush", "ruleset")
    # A new link takes a moment: the bridge learns, the neighbours resolve.
    deadline = time.monotonic() + 10
    while not _arrivals(probe):
        assert time.monotonic() < deadline, "POSITIVE CONTROL FAILED: without rules nothing arrives"
    _nft(HOST, "-f", "-", text=rules)
    arrived = _arrivals(probe) > 0
    _nft(HOST, "flush", "ruleset")
    assert _arrivals(probe), "POSITIVE CONTROL FAILED: nothing arrives once the rules are gone"
    return arrived


# ---------------------------------------------------------------------------
# E04: a local program that relays for others
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("host", PUBLIC)
@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_a_relay_lends_its_exemption_to_whoever_can_reach_it(sites, protocol: str, host: str) -> None:
    """The firewall sees who owns the socket, not who asked: documented, not contained."""
    _host_on_uplink()
    rules = ruleset()
    assert not _leaves(lambda: _run(HOST, _DIRECT, ORDINARY, protocol, host, PORT), rules)
    assert _leaves(lambda: _run(HOST, _RELAYED, EXEMPT, ORDINARY, protocol, host, PORT), rules)
    assert not _leaves(lambda: _run(HOST, _RELAYED, ORDINARY, ORDINARY, protocol, host, PORT), rules)


@pytest.mark.parametrize("host", PUBLIC)
@pytest.mark.parametrize("allow_root", [False, True], ids=["default", "allow-root"])
def test_a_root_service_relays_only_with_allow_root(sites, allow_root: bool, host: str) -> None:
    _host_on_uplink()
    probe = lambda: _run(HOST, _RELAYED, 0, ORDINARY, "udp", host, PORT)  # noqa: E731
    assert _leaves(probe, ruleset(allow_root=allow_root)) is allow_root


# ---------------------------------------------------------------------------
# E05: another Tor, containers and VMs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("host", PUBLIC)
def test_a_second_tor_is_exempt_only_under_the_account_of_the_first(sites, host: str) -> None:
    """A system Tor beside TTP's, or an external one: the exemption is the account's."""
    _host_on_uplink()
    assert _leaves(lambda: _run(HOST, _DIRECT, TOR_UID, "tcp", host, PORT), ruleset())
    assert not _leaves(lambda: _run(HOST, _DIRECT, TOR_UID + 1, "tcp", host, PORT), ruleset())


def _attach_routed() -> None:
    """Docker's default: the guest's gateway is the host, which forwards."""
    _host_on_uplink()
    _ip("link", "add", "g0", "netns", HOST, "type", "veth", "peer", "eth0", "netns", GUEST)
    _address(HOST, "g0", "10.50.0.1/24", "fd50::1/64")
    _address(GUEST, "eth0", "10.50.0.2/24", "fd50::2/64")
    _gateway(GUEST, "10.50.0.1", "fd50::1")
    for key in ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"):
        _exec_in_ns(HOST, "sysctl", "-qw", f"{key}=1", check=True)


def _attach_beside(iface: str) -> None:
    _address(GUEST, iface, "203.0.113.9/24", "2001:db8:5::9/64")
    _gateway(GUEST, "203.0.113.1", "2001:db8:5::1")


def _attach_bridged() -> None:
    """A VM on a Linux bridge that also holds the physical link."""
    _ip_in(HOST, "link", "add", "br0", "type", "bridge", "forward_delay", "0")
    _ip("link", "add", "g0", "netns", HOST, "type", "veth", "peer", "eth0", "netns", GUEST)
    for port in ("up0", "g0"):
        _ip_in(HOST, "link", "set", port, "master", "br0", "up")
    # With br_netfilter loaded and on, bridged packets would cross the host's
    # forward hook. Off is the kernel's behaviour without the module.
    for family in ("iptables", "ip6tables"):
        key = f"net/bridge/bridge-nf-call-{family}"
        if Path("/proc/sys", key).exists():
            _exec_in_ns(HOST, "sysctl", "-qw", f"{key}=0", check=True)
    _host_on_uplink("br0")
    _attach_beside("eth0")


def _attach_child(kind: str, *mode: str) -> Callable[[], None]:
    def attach() -> None:
        _host_on_uplink()
        _ip_in(HOST, "link", "add", "link", "up0", "name", "child0", "type", kind, *mode)
        _ip_in(HOST, "link", "set", "child0", "netns", GUEST)
        _attach_beside("child0")

    return attach


ATTACHMENTS = {
    "routed": (_attach_routed, False),
    "bridged": (_attach_bridged, True),
    "macvlan": (_attach_child("macvlan", "mode", "bridge"), True),
    "ipvlan": (_attach_child("ipvlan", "mode", "l2"), True),
}


@pytest.mark.parametrize("host", PUBLIC)
@pytest.mark.parametrize("how", ATTACHMENTS)
def test_a_guest_is_contained_only_when_the_host_routes_for_it(sites, how: str, host: str) -> None:
    """Routed traffic is dropped; what never crosses the host's IP stack is outside TTP."""
    attach, outside = ATTACHMENTS[how]
    attach()
    rules = ruleset()
    for protocol in ("udp", "tcp"):
        probe = lambda: _run(GUEST, _DIRECT, ORDINARY, protocol, host, PORT)  # noqa: B023, E731
        assert _leaves(probe, rules) is outside, protocol


# ---------------------------------------------------------------------------
# IPv6 neighbour discovery (#406): how the host finds its gateway
# ---------------------------------------------------------------------------

_ND_COUNTER = """
table inet ttpb_seen {
    counter probes { }
    chain arriving {
        type filter hook prerouting priority -300; policy accept;
        meta l4proto ipv6-icmp @th,64,128 0x20010db8000500000000000000000bad counter name probes
        icmpv6 type nd-router-solicit counter name probes
    }
}
"""

#: A neighbour discovery message written by a program, as any root process can. The
#: target is what it could smuggle out: sixteen bytes of its choice.
_FORGED = """
import os, socket, struct, sys
uid, kind, host, iface = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as s:
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
    os.setgroups([]); os.setgid(uid); os.setuid(uid)
    target = b"" if kind == 133 else socket.inet_pton(socket.AF_INET6, "2001:db8:5::bad")
    try:
        s.sendto(struct.pack("!BBHI", kind, 0, 0, 0) + target, (host, 0, 0, socket.if_nametoindex(iface)))
    except OSError:
        pass  # refused: what left is counted on the far side
print("sent")
"""


def _forget_neighbours(ns: str, iface: str) -> None:
    _ip_in(ns, "-6", "neigh", "flush", "dev", iface)


def test_an_exempt_program_still_finds_a_gateway_the_kernel_forgot(sites) -> None:
    _host_on_uplink()

    def probe(uid: int) -> None:
        _forget_neighbours(HOST, "up0")
        _run(HOST, _DIRECT, uid, "tcp", PUBLIC[1], PORT)

    assert _leaves(lambda: probe(EXEMPT), ruleset())
    assert not _leaves(lambda: probe(ORDINARY), ruleset())
    with patch("ttp.tor_detect.is_ipv6_supported", return_value=False):
        blocked = _capture_ttp_ruleset()
    assert not _leaves(lambda: probe(EXEMPT), blocked), "IPv6 is blocked, and something left"


@pytest.mark.parametrize("ipv6", [True, False], ids=["ipv6", "ipv6-blocked"])
def test_a_neighbour_can_find_the_host_only_when_ipv6_is_on(sites, ipv6: bool) -> None:
    _host_on_uplink()

    def found() -> bool:
        _forget_neighbours(WAN, "wan0")
        _run(WAN, _DIRECT, 0, "udp", "2001:db8:5::5", PORT)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if "lladdr" in _exec_in_ns(WAN, "ip", "-6", "neigh", "show", "2001:db8:5::5").stdout:
                return True
            time.sleep(0.05)
        return False

    assert found(), "POSITIVE CONTROL FAILED: without rules the host does not answer"
    with patch("ttp.tor_detect.is_ipv6_supported", return_value=ipv6):
        _nft(HOST, "-f", "-", text=_capture_ttp_ruleset())
    assert found() is ipv6


@pytest.mark.parametrize("uid", [0, ORDINARY], ids=["root", "user"])
@pytest.mark.parametrize("kind", [135, 136], ids=["solicitation", "advertisement"])
def test_a_program_cannot_write_its_own_neighbour_message(sites, kind: int, uid: int) -> None:
    _host_on_uplink()
    _nft(WAN, "delete", "table", "inet", "ttpb_seen")
    _nft(WAN, "-f", "-", text=_ND_COUNTER)
    assert not _leaves(lambda: _run(HOST, _FORGED, uid, kind, "2001:db8:5::1", "up0"), ruleset())


@pytest.mark.parametrize(("host", "leaves"), [("ff02::2", True), ("2001:db8:5::1", False)], ids=["link", "address"])
def test_a_router_solicitation_goes_only_to_the_link(sites, host: str, leaves: bool) -> None:
    """Network managers send this one from a program, so its destination is what bounds it."""
    _host_on_uplink()
    _nft(WAN, "delete", "table", "inet", "ttpb_seen")
    _nft(WAN, "-f", "-", text=_ND_COUNTER)
    assert _leaves(lambda: _run(HOST, _FORGED, 0, 133, host, "up0"), ruleset()) is leaves
