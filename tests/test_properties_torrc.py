# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Properties of the generated torrc, derived from the threat model (#247).

docs/security-assessment.md: the torrc configures the Tor daemon that carries
every connection on the host (THR-TOR), and ADR 0005 writes user-supplied
bridge lines into it. So no input may add a directive, a bridge line must stay
one bridge, and the directives every session relies on are always there.

Lines are read as Tor reads them: a line ending in a backslash continues on
the next one, and ``#`` starts a comment.
"""

import string

from hypothesis import example, given, settings
from hypothesis import strategies as st

from ttp.commands._validation import validate_bridge_line
from ttp.tor_config import _build_torrc_content

CI = settings(derandomize=True, max_examples=300, deadline=None)

TRANSPORTS = ("", "obfs4 ", "snowflake ", "meek ", "meek_lite ")
ipv4 = st.ip_addresses(v=4).map(str)
ipv6 = st.ip_addresses(v=6).map(lambda a: f"[{a}]")
address = st.tuples(st.one_of(ipv4, ipv6), st.integers(1, 65535)).map(lambda t: f"{t[0]}:{t[1]}")
argument = st.text(alphabet=string.printable.strip(), min_size=1, max_size=20)
bridge_like = st.builds(
    lambda transport, addr, args: transport + " ".join([addr, *args]),
    st.sampled_from(TRANSPORTS),
    address,
    st.lists(argument, max_size=3),
)
bridge_text = st.one_of(bridge_like, st.text(max_size=60))


def logical_lines(torrc: str) -> list[str]:
    """The configuration lines Tor sees: continuations joined, comments dropped."""
    lines, pending = [], ""
    for raw in torrc.split("\n"):
        if raw.endswith("\\"):
            pending += raw[:-1]
            continue
        line, pending = (pending + raw).split("#", 1)[0].strip(), ""
        if line:
            lines.append(line)
    return lines


def keywords(torrc: str) -> list[str]:
    return [line.split()[0] for line in logical_lines(torrc)]


def accepted(texts: list[str]) -> list[str]:
    kept = []
    for text in texts:
        try:
            validate_bridge_line(text)
        except ValueError:
            continue
        kept.append(text)
    return kept


ALL_TRANSPORTS = ["1.2.3.4:443", "obfs4 1.2.3.4:443", "snowflake 1.2.3.4:443", "meek 1.2.3.4:443"]


def assert_bridges_stay_bridges(torrc: str, bridges: list[str], ipv6: bool) -> None:
    found = keywords(torrc)
    assert found.count("Bridge") == len(bridges), logical_lines(torrc)
    assert set(found) <= set(keywords(_build_torrc_content("debian-tor", 9041, 9054, True, ALL_TRANSPORTS, ipv6)))


@CI
@given(st.lists(bridge_text, max_size=4), st.booleans())
@example(texts=["1.1.1.1:1 \\", "2.2.2.2:2"], ipv6=False)  # accepted before #247: Tor read one bridge
def test_every_accepted_bridge_line_stays_one_bridge_and_adds_no_directive(texts: list[str], ipv6: bool) -> None:
    bridges = accepted(texts)
    assert_bridges_stay_bridges(_build_torrc_content("debian-tor", 9041, 9054, True, bridges, ipv6), bridges, ipv6)


@CI
@given(st.lists(st.text(max_size=40), min_size=1, max_size=3))
@example(bridges=["1.1.1.1:1 \\", "2.2.2.2:2"])
def test_the_writer_itself_refuses_a_bridge_that_would_not_stay_one_line(bridges: list[str]) -> None:
    """Defence in depth: the writer is reached by several callers, not only after the validator."""
    try:
        torrc = _build_torrc_content("debian-tor", 9041, 9054, True, bridges, False)
    except ValueError:
        return
    assert_bridges_stay_bridges(torrc, bridges, False)


@CI
@given(
    st.integers(1, 65535),
    st.integers(1, 65535),
    st.booleans(),
    st.booleans(),
    st.lists(bridge_like, max_size=3),
)
def test_the_directives_every_session_relies_on_are_always_there(
    trans_port: int, dns_port: int, ipv6: bool, use_bridges: bool, bridges: list[str]
) -> None:
    lines = logical_lines(
        _build_torrc_content("debian-tor", trans_port, dns_port, use_bridges, accepted(bridges), ipv6)
    )
    for required in (
        f"TransPort {trans_port}",
        f"DNSPort {dns_port}",
        "SocksPort 0",
        "AutomapHostsOnResolve 1",
        "CookieAuthentication 1",
        "ControlSocket /run/tor/ttp/control.sock",
        "MapAddress use-application-dns.net 0.0.0.0",
        f"ClientUseIPv6 {int(ipv6)}",
    ):
        assert lines.count(required) == 1, required
    assert ("UseBridges 1" in lines) == bool(use_bridges and accepted(bridges))
