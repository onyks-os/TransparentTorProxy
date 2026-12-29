# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""A question asked before ``ttp start``, never answered, and asked again after it.

When another firewall already has the kernel tracking connections, the retry
belongs to a connection the kernel knows. It never passes TTP's redirect and,
with no reply seen, it is still ``ct state new``. It must be refused, and it is
not an alarm: the alarm counters say that the redirect failed, and one packet on
them cuts the whole session off until it is restarted.
"""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Generator
from contextlib import contextmanager

import pytest

from tests.nse_paths import ruleset, without
from tests.test_nse_boundaries import HOST, ORDINARY, WAN, _host_on_uplink, _ip_in, _nft, sites  # noqa: F401
from tests.test_nse_rules import TOR_UID

pytestmark = [pytest.mark.nse, pytest.mark.real_binary_lookup]

ALARMS = ("dns_unredirected_rejected", "tcp_unredirected_rejected")

#: What ufw or firewalld do to every host: a rule on the connection's state.
_TRACKING = "table inet other { chain out { type filter hook output priority 0; ct state established accept; }; }"

#: The WAN counts what arrives and answers nothing, so the connection stays unreplied.
_SILENT_WAN = """
table inet silent {
    counter arrived { }
    chain arriving {
        type filter hook prerouting priority -300; policy accept;
        meta l4proto { tcp, udp } counter name arrived drop
    }
}
"""

#: One socket, so one source port: asks, waits to be told, asks again. A TCP
#: socket's second question is the kernel's own retransmission of the SYN.
_ASK_TWICE = """
import os, socket, sys, time
uid, protocol, host, port = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
os.setgroups([]); os.setgid(uid); os.setuid(uid)
s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET,
                  socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM)
s.setblocking(False)
def ask():
    try:
        s.connect((host, port)) if protocol == "tcp" else s.sendto(b"question", (host, port))
    except (BlockingIOError, PermissionError, ConnectionRefusedError):
        pass
ask()
print("asked", flush=True)
sys.stdin.readline()
if protocol == "udp":
    ask()
else:
    time.sleep(3.5)
print("again", flush=True)
"""

QUESTIONS = [
    pytest.param("udp", "198.51.100.80", 53, id="dns-udp"),
    pytest.param("udp", "2001:db8:80::80", 53, id="dns-udp-ipv6"),
    pytest.param("tcp", "198.51.100.80", 53, id="dns-tcp"),
    pytest.param("tcp", "2001:db8:80::80", 53, id="dns-tcp-ipv6"),
    pytest.param("tcp", "198.51.100.80", 853, id="dot"),
    pytest.param("tcp", "2001:db8:80::80", 853, id="dot-ipv6"),
    pytest.param("tcp", "8.8.8.8", 443, id="doh"),
    pytest.param("tcp", "2001:4860:4860::8888", 443, id="doh-ipv6"),
    pytest.param("tcp", "198.51.100.80", 8443, id="any-tcp"),
    pytest.param("tcp", "2001:db8:80::80", 8443, id="any-tcp-ipv6"),
]


#: A resolver on the WAN side that answers every datagram and every connection.
_RESOLVER = """
import socket, threading
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("10.9.9.9", 53))
tcp = socket.create_server(("10.9.9.9", 53))
def connections():
    while True:
        c, _ = tcp.accept()
        threading.Thread(target=lambda: [c.sendall(b"answer") for _ in iter(lambda: c.recv(64), b"")]).start()
threading.Thread(target=connections, daemon=True).start()
print("ready", flush=True)
while True:
    _, who = udp.recvfrom(64)
    udp.sendto(b"answer", who)
"""

#: One socket that has its answer before the start, and asks again after it.
_ASK_ANSWERED = """
import os, socket, sys, time
uid, protocol = int(sys.argv[1]), sys.argv[2]
os.setgroups([]); os.setgid(uid); os.setuid(uid)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM)
s.settimeout(2); s.connect(("10.9.9.9", 53)); s.send(b"question"); assert s.recv(64) == b"answer"
print("asked", flush=True)
sys.stdin.readline()
asked = time.monotonic()
try:
    s.send(b"question"); s.recv(64); print("answered", flush=True)
except OSError:
    print("refused at once" if time.monotonic() - asked < 1 else "timed out", flush=True)
"""


def _packets(ns: str, table: str) -> dict[str, int]:
    listed = json.loads(_nft(ns, "-j", "list", "counters", "table", "inet", table))["nftables"]
    return {item["counter"]["name"]: item["counter"]["packets"] for item in listed if "counter" in item}


@contextmanager
def _started(ns: str, script: str, *args: object) -> Generator[subprocess.Popen[str], None, None]:
    process = subprocess.Popen(
        ["nsenter", f"--net=/var/run/netns/{ns}", "python3", "-c", script, *map(str, args)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        yield process
    finally:
        process.kill()
        process.communicate(timeout=5)


def _ask_across_the_start(rules: str, protocol: str, host: str, port: int) -> tuple[int, dict[str, int]]:
    """Ask, load *rules*, ask again. Returns what then left, and TTP's counters."""
    with _started(HOST, _ASK_TWICE, ORDINARY, protocol, host, port) as asker:
        assert asker.stdin is not None and asker.stdout is not None
        assert asker.stdout.readline() == "asked\n"
        _nft(HOST, "-f", "-", text=rules)
        before = _packets(WAN, "silent")["arrived"]
        assert before, "POSITIVE CONTROL FAILED: the first question never arrived"
        asker.stdin.write("\n")
        asker.stdin.flush()
        assert asker.stdout.readline() == "again\n"
        return _packets(WAN, "silent")["arrived"] - before, _packets(HOST, "ttp")


@pytest.fixture
def silent_wan(sites) -> None:  # noqa: F811
    _host_on_uplink()
    _nft(WAN, "-f", "-", text=_SILENT_WAN)
    _nft(HOST, "-f", "-", text=_TRACKING)


@pytest.mark.parametrize("lan_bypass", [False, True], ids=["default", "lan-bypass"])
@pytest.mark.parametrize(("protocol", "host", "port"), QUESTIONS)
def test_a_question_from_before_the_start_is_refused_without_an_alarm(
    silent_wan, protocol: str, host: str, port: int, lan_bypass: bool
) -> None:
    left, counters = _ask_across_the_start(ruleset(lan_bypass=lan_bypass), protocol, host, port)
    assert left == 0
    assert counters["cleartext_rejected"] > 0, f"the second question met no rule of TTP's: {counters}"
    assert {name: counters[name] for name in ALARMS} == dict.fromkeys(ALARMS, 0)


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_an_answered_question_does_not_go_on_to_a_lan_resolver(sites, protocol: str) -> None:  # noqa: F811
    """LAN bypass excludes DNS, also on a connection that a LAN resolver answered before the start."""
    _host_on_uplink()
    _ip_in(WAN, "addr", "add", "10.9.9.9/32", "dev", "lo")
    _nft(HOST, "-f", "-", text=_TRACKING)
    with _started(WAN, _RESOLVER) as resolver:
        assert resolver.stdout is not None and resolver.stdout.readline() == "ready\n"
        for rules, outcome in ((None, "answered"), (ruleset(lan_bypass=True), "refused at once")):
            with _started(HOST, _ASK_ANSWERED, ORDINARY, protocol) as asker:
                assert asker.stdin is not None and asker.stdout is not None
                assert asker.stdout.readline() == "asked\n"
                if rules:
                    _nft(HOST, "-f", "-", text=rules)
                asker.stdin.write("\n")
                asker.stdin.flush()
                assert asker.stdout.readline() == f"{outcome}\n", "without TTP" if rules is None else "with TTP"
    assert {name: _packets(HOST, "ttp")[name] for name in ALARMS} == dict.fromkeys(ALARMS, 0)


@pytest.mark.parametrize(("protocol", "host", "port"), QUESTIONS)
def test_a_new_question_that_is_not_redirected_is_still_an_alarm(
    silent_wan, protocol: str, host: str, port: int
) -> None:
    """The alarm must not be lost with the false one: here the redirect really is missing."""
    broken = without(
        ruleset(lan_bypass=False), 'counter name "dns_redirected" dnat', 'counter name "tcp_redirected" dnat'
    )
    _nft(HOST, "-f", "-", text=broken)
    before = _packets(WAN, "silent")["arrived"]
    with _started(HOST, _ASK_TWICE, ORDINARY, protocol, host, port) as asker:
        assert asker.stdout is not None and asker.stdout.readline() == "asked\n"
        assert _packets(WAN, "silent")["arrived"] == before
        assert sum(_packets(HOST, "ttp")[name] for name in ALARMS) > 0


NO_ALARM = [
    pytest.param(ORDINARY, {}, "198.51.100.80", False, id="redirected"),
    pytest.param(ORDINARY, {}, "2001:db8:80::80", False, id="redirected-ipv6"),
    pytest.param(ORDINARY, {}, "203.0.113.5", False, id="own-address"),
    pytest.param(ORDINARY, {}, "127.0.0.1", False, id="loopback"),
    pytest.param(ORDINARY, {"lan_bypass": True}, "10.9.9.9", True, id="lan"),
    pytest.param(ORDINARY, {"lan_bypass": True}, "fd00:9::9", True, id="lan-ipv6"),
    pytest.param(TOR_UID, {}, "198.51.100.80", True, id="tor"),
    pytest.param(1000, {"bypass": True}, "198.51.100.80", True, id="bypass-user"),
    pytest.param(1000, {"bypass": True}, "2001:db8:80::80", True, id="bypass-user-ipv6"),
    pytest.param(0, {"allow_root": True}, "198.51.100.80", True, id="allow-root"),
]


@pytest.mark.parametrize(("uid", "options", "host", "leaves"), NO_ALARM)
def test_a_connection_that_is_redirected_or_exempt_is_no_alarm(
    silent_wan, uid: int, options: dict[str, bool], host: str, leaves: bool
) -> None:
    """The alarm on un-redirected TCP sits below every exemption: none of them may reach it."""

    def arrives(wait: float) -> bool:
        before = _packets(WAN, "silent")["arrived"]
        with _started(HOST, _ASK_TWICE, uid, "tcp", host, 8443) as asker:
            assert asker.stdout is not None and asker.stdout.readline() == "asked\n"
            deadline = time.monotonic() + wait
            while (left := _packets(WAN, "silent")["arrived"] - before) == 0 and time.monotonic() < deadline:
                time.sleep(0.05)
        return left > 0

    # Without rules first: a control, and the kernel learns the gateway's address.
    assert arrives(5) is (host not in ("203.0.113.5", "127.0.0.1")), "POSITIVE CONTROL FAILED"
    _nft(HOST, "-f", "-", text=ruleset(**{"lan_bypass": False, "bypass": False, **options}))
    assert arrives(1) is leaves
    assert {name: _packets(HOST, "ttp")[name] for name in ALARMS} == dict.fromkeys(ALARMS, 0)


#: One TCP segment the kernel cannot place in any connection, sent past the socket layer.
_STRAY_SEGMENT = """
import sys
from scapy.all import IP, IPv6, TCP, Raw, L3RawSocket, L3RawSocket6, conf
host, flags = sys.argv[1:]
segment = TCP(sport=40000, dport=53, flags=flags, seq=1) / Raw(b"question")
socket6 = ":" in host
packet = (IPv6(dst=host) if socket6 else IP(dst=host)) / segment
(L3RawSocket6 if socket6 else L3RawSocket)(iface="up0").send(packet)
print("asked", flush=True)
"""


@pytest.mark.parametrize("flags", ["R", "FS"])
@pytest.mark.parametrize("host", ["10.9.9.9", "fd00:9::9"])
def test_a_stray_segment_does_not_reach_a_lan_resolver(silent_wan, host: str, flags: str) -> None:
    """The kernel tracks no connection for it, so rules on the connection's port miss it."""

    def arrived() -> int:
        before = _packets(WAN, "silent")["arrived"]
        with _started(HOST, _STRAY_SEGMENT, host, flags) as sender:
            assert sender.stdout is not None and sender.stdout.readline() == "asked\n"
        return _packets(WAN, "silent")["arrived"] - before

    assert arrived() == 1, "POSITIVE CONTROL FAILED: the segment does not leave without TTP"
    _nft(HOST, "-f", "-", text=ruleset(lan_bypass=True))
    assert arrived() == 0
    assert {name: _packets(HOST, "ttp")[name] for name in ALARMS} == dict.fromkeys(ALARMS, 0)
