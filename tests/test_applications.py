# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The applications scenario's reading of a capture: who the guest talked to."""

from __future__ import annotations

import pytest

pytest.importorskip("nse")

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, ICMPv6ND_NS, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from scripts.vm.lifecycle import applications

GUEST, GATEWAY = "52:54:00:12:34:56", "52:55:0a:00:02:02"
CONSENSUS = """\
network-status-version 3 microdesc
r relay1 AAAA 2038-01-01 00:00:00 192.0.2.10 9001 0
a [2001:DB8::10]:9002
m digest
r relay2 BBBB 2038-01-01 00:00:00 192.0.2.20 443 80
"""
RELAYS = {("192.0.2.10", 9001), ("2001:db8::10", 9002), ("192.0.2.20", 443)}


def _out(packet):
    return Ether(src=GUEST, dst=GATEWAY) / packet


def test_every_relay_address_of_a_consensus_is_read() -> None:
    assert applications.relays(CONSENSUS) == RELAYS


def test_the_relays_built_into_tor_are_read_in_both_families() -> None:
    printed = "192.0.2.40 orport=9001\n192.0.2.41 orport=443\nipv6=[2001:DB8::41]:443\n"
    assert applications.fallbacks(printed) == {("192.0.2.40", 9001), ("192.0.2.41", 443), ("2001:db8::41", 443)}


@pytest.mark.parametrize(
    "packet",
    [
        IP(dst="192.0.2.10") / TCP(dport=9001),
        IPv6(dst="2001:db8::10") / TCP(dport=9002),
        IP(dst="10.0.2.2") / UDP(dport=67),
        ARP(),
        IPv6(dst="ff02::1:ff00:2") / ICMPv6ND_NS(),
    ],
)
def test_tor_and_the_link_itself_are_no_strangers(packet) -> None:
    assert not applications.strangers(applications.sent([_out(packet)], GUEST), RELAYS)


@pytest.mark.parametrize(
    "packet",
    [
        IP(dst="192.0.2.10") / TCP(dport=443),  # a relay's address, but not its port
        IP(dst="192.0.2.20") / UDP(dport=443),  # a relay's address and port, but QUIC
        IP(dst="198.51.100.1") / TCP(dport=443, flags="R"),
        IP(dst="224.0.0.251") / UDP(dport=5353),
        IP(dst="198.51.100.1") / ICMP(),
        IPv6(dst="2001:db8::99") / ICMPv6EchoRequest(),
        IP(dst="198.51.100.1", proto=47) / Raw(b"gre"),
        Raw(b"not IP at all"),
    ],
)
def test_anything_else_is_a_stranger(packet) -> None:
    assert sum(applications.strangers(applications.sent([_out(packet)], GUEST), RELAYS).values()) == 1


def test_what_reaches_the_guest_is_not_what_it_sent() -> None:
    reply = Ether(src=GATEWAY, dst=GUEST) / IP(src="198.51.100.1") / TCP(sport=443)
    assert not applications.sent([reply], GUEST)


def test_the_address_in_a_stun_answer_is_read() -> None:
    address = (0x2112A442 ^ int.from_bytes(bytes([203, 0, 113, 7]))).to_bytes(4)
    message = bytes(20) + b"\x80\x22\x00\x03abc\x00" + b"\x00\x20\x00\x08\x00\x01\x00\x00" + address
    answer = Ether() / IP(src="192.0.2.30") / UDP(sport=19302) / Raw(message)
    assert applications.mapped([answer]) == {"203.0.113.7"}
    assert applications.mapped([Ether() / IP() / UDP(sport=443) / Raw(message)]) == set()
