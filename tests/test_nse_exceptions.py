# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Zero-leak suite, exceptions: who bypasses TTP, and what the LAN bypass opens.

Scenarios E02 and E03 of docs/security/leak-testing-plan.md at the ruleset, in
both address families. An exception is tested from both sides: the named
principal or destination gets out, and the one next to it does not.
"""

from __future__ import annotations

import pytest

from tests.nse_paths import on_wire, ruleset, seen_unprotected
from tests.test_nse_rules import (
    HOST_V4,
    HOST_V6,
    Probe,
    ProcessIdentity,
    ns_sandbox,  # noqa: F401 - a fixture
    stimuli,
)

pytestmark = [pytest.mark.nse, pytest.mark.real_binary_lookup]

WAN = ["203.0.113.80", "2001:db8:80::80"]
#: Exempted by ``_capture_ttp_ruleset``: UID 1000 and GID 1000.
EXEMPT, NEIGHBOUR = 1000, 1001


class As(Probe):
    """A probe sent with a full identity, where Probe gives a UID its own GID."""

    def __init__(self, stimulus, identity: ProcessIdentity) -> None:  # type: ignore[no-untyped-def]
        super().__init__(stimulus)
        self._identity = identity

    @property
    def identity(self) -> ProcessIdentity:
        return self._identity


def _stimulus(protocol: str, host: str):  # type: ignore[no-untyped-def]
    return stimuli.udp(host, 4242) if protocol == "udp" else stimuli.tcp_connect(host, 80, timeout=0.5)


# ---------------------------------------------------------------------------
# E02: only the documented principals bypass
# ---------------------------------------------------------------------------

IDENTITIES = {
    "uid": (ProcessIdentity(uid=EXEMPT, gid=NEIGHBOUR), True),
    "gid": (ProcessIdentity(uid=NEIGHBOUR, gid=EXEMPT), True),
    "neighbour": (ProcessIdentity(uid=NEIGHBOUR, gid=NEIGHBOUR), False),
    # nft's skgid is the socket's own GID: being a member is not enough.
    "supplementary-group": (ProcessIdentity(uid=NEIGHBOUR, gid=NEIGHBOUR, groups=(EXEMPT,)), False),
    "root": (ProcessIdentity(uid=0, gid=0), False),
}


@pytest.mark.parametrize("host", WAN)
@pytest.mark.parametrize("protocol", ["udp", "tcp"])
@pytest.mark.parametrize("who", IDENTITIES)
def test_only_the_named_principals_bypass(ns_sandbox, who: str, protocol: str, host: str) -> None:  # noqa: F811
    ns, loop = ns_sandbox
    identity, bypasses = IDENTITIES[who]
    probe = As(_stimulus(protocol, host), identity)
    seen_unprotected(ns, loop, probe, f"{who}, {protocol} to {host}")
    assert on_wire(ns, loop, ruleset(), probe, f"{who}, {protocol} to {host}") is bypasses


@pytest.mark.parametrize("host", WAN)
@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_allow_root_exempts_root_and_nobody_else(ns_sandbox, protocol: str, host: str) -> None:  # noqa: F811
    ns, loop = ns_sandbox
    rules = ruleset(allow_root=True)
    root = As(_stimulus(protocol, host), ProcessIdentity(uid=0, gid=0))
    other = As(_stimulus(protocol, host), ProcessIdentity(uid=NEIGHBOUR, gid=NEIGHBOUR))
    assert on_wire(ns, loop, rules, root, f"root, {protocol} to {host}")
    assert not on_wire(ns, loop, rules, other, f"neighbour of root, {protocol} to {host}")


# ---------------------------------------------------------------------------
# E03: the LAN, open and closed
# ---------------------------------------------------------------------------

#: On-link (the veth's own subnet) and behind the gateway, one per private range.
LAN = [HOST_V4, "10.0.2.7", "172.16.0.7", "192.168.7.7", "169.254.7.7", HOST_V6, "fd00:2::7"]
#: One past each private range: what a widened prefix would let out.
OUTSIDE = ["11.0.0.1", "172.32.0.1", "192.169.0.1", "169.255.0.1", "2001:db8::7"]


def _ordinary(protocol: str, host: str) -> As:
    return As(_stimulus(protocol, host), ProcessIdentity(uid=NEIGHBOUR, gid=NEIGHBOUR))


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
@pytest.mark.parametrize("host", LAN)
def test_the_lan_is_reachable_only_with_the_lan_bypass(ns_sandbox, host: str, protocol: str) -> None:  # noqa: F811
    ns, loop = ns_sandbox
    probe = _ordinary(protocol, host)
    assert on_wire(ns, loop, ruleset(lan_bypass=True), probe, f"LAN open, {protocol} to {host}")
    assert not on_wire(ns, loop, ruleset(lan_bypass=False), probe, f"LAN closed, {protocol} to {host}")


@pytest.mark.parametrize("host", OUTSIDE)
def test_the_lan_bypass_ends_at_the_private_ranges(ns_sandbox, host: str) -> None:  # noqa: F811
    ns, loop = ns_sandbox
    probe = _ordinary("udp", host)
    seen_unprotected(ns, loop, probe, f"UDP to {host}")
    assert not on_wire(ns, loop, ruleset(lan_bypass=True), probe, f"just outside the LAN, {host}")
