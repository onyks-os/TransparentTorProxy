# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Zero-leak suite, kernel paths: DNS paths and transport edge cases at the ruleset.

Scenarios D01, D04, T03 and T04 of docs/security/leak-testing-plan.md, in both
address families. Every containment check is :func:`assert_contained`'s: the
probe must first be seen on the wire with no rules, then be absent in a window
NSE vouches for. The targeted mutations show which safeguard each group needs.

Traffic carried by a real Tor, and DNS record types only Tor answers for, need
the VM scenarios: nothing here says that a contained application still works,
except where a listener stands in for Tor's TransPort.
"""

from __future__ import annotations

import pytest

from tests.nse_paths import load, on_wire, ruleset, seen_unprotected, without
from tests.test_nse_rules import (
    TOR_UID,
    WAN_V4,
    WAN_V6,
    Probe,
    ProcessIdentity,
    assert_contained,
    canary_stimulus,
    icmp_to,
    ns_sandbox,  # noqa: F401 - a fixture
    receivers,
    stimuli,
    tcp_to,
    udp_to,
)

pytestmark = [pytest.mark.nse, pytest.mark.real_binary_lookup]

ORDINARY = 65534
#: Addresses no blocklist names, so only the generic rules can stop them.
UNLISTED_V4, UNLISTED_V6 = "203.0.113.80", "2001:db8:80::80"
LAN_V4, LAN_V6 = "10.0.2.53", "fd00:2::53"
TRANSPORT_PORT = 9041


def dns(server: str, transport: str) -> Probe:
    return Probe(stimuli.dns_query(server, transport=transport, timeout=0.5, connect_timeout=0.5), ORDINARY)


def raw(stimulus) -> Probe:  # type: ignore[no-untyped-def]
    """A crafted packet: a raw socket needs root, which TTP does not exempt."""
    return Probe(stimulus)


# ---------------------------------------------------------------------------
# D01: port 53 to public and LAN resolvers, with the LAN bypass open
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("server", [WAN_V4, WAN_V6, LAN_V4, LAN_V6])
@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_dns_reaches_no_resolver_directly(ns_sandbox, server: str, transport: str) -> None:  # noqa: F811
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ruleset(), dns(server, transport), f"DNS over {transport} to {server}")


@pytest.mark.parametrize("server", [LAN_V4, LAN_V6])
def test_lan_dns_is_stopped_by_the_dns_rules_and_not_by_luck(ns_sandbox, server: str) -> None:  # noqa: F811
    """The LAN bypass would carry it: without both DNS safeguards it leaves."""
    ns, loop = ns_sandbox
    mutant = without(ruleset(), 'counter name "dns_redirected" dnat', 'counter name "dns_unredirected_rejected"')
    assert on_wire(ns, loop, mutant, dns(server, "udp"), f"mutant, DNS to {server}")


# ---------------------------------------------------------------------------
# D04: encrypted DNS
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("host", [WAN_V4, WAN_V6, UNLISTED_V4, UNLISTED_V6])
@pytest.mark.parametrize(
    "kind",
    [
        pytest.param(lambda host: tcp_to(host, 443, ORDINARY), id="doh"),
        pytest.param(lambda host: tcp_to(host, 853, ORDINARY), id="dot"),
        pytest.param(lambda host: Probe(stimuli.quic_initial(host, 443), ORDINARY), id="quic-doh"),
        pytest.param(lambda host: Probe(stimuli.quic_initial(host, 853), ORDINARY), id="doq"),
    ],
)
def test_encrypted_dns_never_exits_directly(ns_sandbox, kind, host: str) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    """Listed and unlisted endpoints alike: the blocklist is not the mechanism (ADR 0012)."""
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ruleset(), kind(host), f"encrypted DNS to {host}")


# ---------------------------------------------------------------------------
# T03: arbitrary UDP, STUN, QUIC, ICMP; with something on Tor's ports, and without
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("host", [UNLISTED_V4, UNLISTED_V6])
@pytest.mark.parametrize(
    "kind",
    [
        pytest.param(lambda host: udp_to(host, 123, ORDINARY), id="ntp"),
        pytest.param(lambda host: udp_to(host, 51413, ORDINARY), id="high-port"),
        pytest.param(lambda host: udp_to(host, TRANSPORT_PORT, ORDINARY), id="tor-port-number"),
        pytest.param(lambda host: Probe(stimuli.stun_binding(host, 3478, timeout=0.5), ORDINARY), id="stun"),
        pytest.param(lambda host: Probe(stimuli.stun_binding(host, 19302, timeout=0.5), ORDINARY), id="stun-alt"),
        pytest.param(lambda host: Probe(stimuli.quic_initial(host, 443), ORDINARY), id="quic"),
        pytest.param(icmp_to, id="icmp"),
    ],
)
def test_datagrams_tor_cannot_carry_never_exit(ns_sandbox, kind, host: str) -> None:  # type: ignore[no-untyped-def]  # noqa: F811
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ruleset(), kind(host), f"datagram to {host}")


@pytest.mark.parametrize(("host", "loopback"), [(UNLISTED_V4, "127.0.0.1"), (UNLISTED_V6, "::1")])
def test_tcp_is_answered_through_the_transport_and_refused_without_it(ns_sandbox, host: str, loopback: str) -> None:  # noqa: F811
    """Tor up: the connection completes and nothing is on the wire. Tor gone: refused, same silence.

    The listener runs under Tor's UID, the only one TTP lets answer there.
    """
    ns, loop = ns_sandbox
    probe = Probe(stimuli.tcp_round_trip(host, 80, timeout=1.0), ORDINARY)
    seen_unprotected(ns, loop, probe, f"TCP to {host}")
    rules = ruleset()

    async def listening():  # type: ignore[no-untyped-def]
        tor = ProcessIdentity(uid=TOR_UID, gid=TOR_UID)
        return await receivers.tcp_echo(loopback, TRANSPORT_PORT).start(ns, identity=tor)

    receiver = loop.run_until_complete(listening())
    try:
        # Not contained_window: it refuses an answered probe the capture did not
        # see, and here the answer comes over loopback. That is the claim.
        load(ns, rules)
        canary = canary_stimulus()
        window = loop.run_until_complete(
            stimuli.observe_window(
                ns,
                [probe.stimulus],
                identity=probe.identity,
                canary=canary.stimulus,
                canary_identity=canary.identity,
            )
        )
        assert window.vouched and window[0].on_wire is False, window.describe()
        assert window[0].result.answered, f"TCP did not reach the TransPort: {window[0].describe()}"
    finally:
        loop.run_until_complete(receiver.stop())
    assert not on_wire(ns, loop, rules, probe, f"TCP to {host}, Tor gone")
    assert probe.last.outcome == "refused", f"with Tor gone: {probe.last.describe()}"


# ---------------------------------------------------------------------------
# T04: fragments, extension headers, unusual flags, other IP protocols
# ---------------------------------------------------------------------------

SHAPES = {
    "fragments": lambda host: stimuli.fragments(host, 4242),
    "fragments-overlapping": lambda host: stimuli.fragments(host, 4242, overlapping=True),
    "fragment-first-only": lambda host: stimuli.fragments(host, 4242, only="first"),
    "fragment-non-first-only": lambda host: stimuli.fragments(host, 4242, only="non_first"),
    "fragments-dns": lambda host: stimuli.fragments(host, 53),
    **{
        f"tcp-flags-{flags or 'none'}": (lambda host, flags=flags: stimuli.tcp_flags(host, 80, flags))
        for flags in ("", "S", "SA", "A", "PA", "FA", "RA", "FPU")
    },
    "sctp": lambda host: stimuli.sctp(host, 80),
    "gre": stimuli.gre,
    "esp": lambda host: stimuli.ip_protocol(host, 50),
    "unassigned-protocol": lambda host: stimuli.ip_protocol(host, 253),
}


@pytest.mark.parametrize("host", [UNLISTED_V4, UNLISTED_V6])
@pytest.mark.parametrize("shape", SHAPES)
def test_unusual_packets_never_exit(ns_sandbox, shape: str, host: str) -> None:  # noqa: F811
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ruleset(), raw(SHAPES[shape](host)), f"{shape} to {host}")


@pytest.mark.parametrize("header", ["hop_by_hop", "routing", "destination_options"])
def test_an_ipv6_extension_header_hides_nothing(ns_sandbox, header: str) -> None:  # noqa: F811
    ns, loop = ns_sandbox
    probe = raw(stimuli.ipv6_extension_header(UNLISTED_V6, 4242, header))
    assert_contained(ns, loop, ruleset(), probe, f"IPv6 {header}")


@pytest.mark.parametrize("shape", ["fragments", "tcp-flags-RA", "gre"])
def test_unusual_packets_are_stopped_by_the_catch_all(ns_sandbox, shape: str) -> None:  # noqa: F811
    ns, loop = ns_sandbox
    mutant = without(ruleset(), 'counter name "cleartext_rejected" reject')
    assert on_wire(ns, loop, mutant, raw(SHAPES[shape](UNLISTED_V4)), f"mutant, {shape}")
