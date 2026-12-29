# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The DNS paths scenario's reading of a capture: which questions left the guest."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

pytest.importorskip("nse")

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from scripts.vm.lifecycle import dns_paths

NAMES = {"libc": "qaaaa.example.com", "public-tcp": "qbbbb.example.com"}


def _question(name: str) -> bytes:
    return bytes(DNS(qd=DNSQR(qname=name)))


@pytest.mark.parametrize(
    "packet",
    [
        Ether() / IP(dst="8.8.8.8") / UDP(dport=53) / Raw(_question("qaaaa.example.com")),
        # A search domain, a resolver that varies the case, another port, IPv6.
        Ether() / IP(dst="10.0.2.3") / UDP(dport=53) / Raw(_question("qaaaa.corp.example.com")),
        Ether() / IP(dst="8.8.8.8") / UDP(dport=53) / Raw(_question("QaAaA.Example.com")),
        Ether() / IP(dst="10.0.2.3") / UDP(dport=5355) / Raw(_question("qaaaa.example.com")),
        Ether() / IPv6(dst="2001:4860:4860::8888") / UDP(dport=53) / Raw(_question("qaaaa.example.com")),
    ],
)
def test_a_name_is_found_however_it_left(packet) -> None:
    assert dns_paths.names_on_wire([packet], NAMES) == {"libc"}


def test_a_name_is_found_over_tcp_and_others_are_not() -> None:
    message = _question("qbbbb.example.com")
    framed = Ether() / IP(dst="8.8.8.8") / TCP(dport=53) / Raw(len(message).to_bytes(2, "big") + message)
    unrelated = Ether() / IP(dst="8.8.8.8") / UDP(dport=53) / Raw(_question("deb.debian.org"))
    assert dns_paths.names_on_wire([unrelated, framed], NAMES) == {"public-tcp"}
    assert dns_paths.names_on_wire([unrelated], NAMES) == set()


def test_a_dns_frame_is_one_sent_to_port_53() -> None:
    assert dns_paths.is_dns(Ether() / IP() / UDP(dport=53))
    assert dns_paths.is_dns(Ether() / IPv6() / TCP(dport=53))
    assert not dns_paths.is_dns(Ether() / IP() / UDP(sport=53, dport=40000))
    assert not dns_paths.is_dns(Ether() / IP() / TCP(dport=443))


def test_a_refused_tcp_attempt_to_the_lan_resolver_is_on_the_wire() -> None:
    """The host's resolver may refuse TCP: then only the SYN left, without the name."""
    names = {"lan-tcp": "q0000.example.com"}
    syn = Ether() / IP(dst=dns_paths.LAN) / TCP(dport=53, flags="S")
    elsewhere = Ether() / IP(dst=dns_paths.PUBLIC) / TCP(dport=53, flags="S")
    assert dns_paths.names_on_wire([syn], names) == {"lan-tcp"}
    assert dns_paths.names_on_wire([elsewhere], names) == set()
    assert dns_paths.names_on_wire([syn], NAMES) == set()


@pytest.mark.parametrize(
    ("failures", "answered", "circuits"), [(0, True, 0), (1, True, 1), (2, True, 2), (3, False, 2)]
)
def test_a_lookup_is_asked_again_through_another_circuit(
    tmp_path, failures: int, answered: bool, circuits: int
) -> None:
    """An exit that fails a lookup fails it again: three attempts on one circuit are one attempt."""
    asked: list[str] = []

    def execute(command: str, timeout: float | None = None) -> tuple[int, str]:
        asked.append(command)
        if "AAAA" in command and "+noshort" not in command:
            tries = [c for c in asked if "AAAA" in c and "+noshort" not in c]
            return (1, "") if len(tries) <= failures else (0, "2001:db8::1")
        return 0, "status: NOTIMP,"

    s = MagicMock(work=tmp_path)
    s.m.execute.side_effect = execute
    dns_paths.types(s, "session")
    assert len(list(tmp_path.glob("unanswered-session-AAAA-*.txt"))) == circuits
    verdicts = {call.args[0]: call.args[1] for call in s.check.call_args_list}
    assert verdicts.pop("session: AAAA is answered") is answered
    assert all(verdicts.values())
    assert asked.count("ttp refresh 2>&1") == circuits
