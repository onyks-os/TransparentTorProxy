#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""D02, D03 and D05 of the leak-testing plan: every way a program can ask for a
name, during a session, measured from outside a VM.

An ordinary user asks through libc, through systemd-resolved's bus and varlink
(also bound to one link), and straight to public and LAN resolvers over UDP and
TCP, for record types Tor answers and for types it does not. Each question uses
a name nobody has asked before, so no cache can answer it, and the name is then
looked for in QEMU's capture: there it is a leak, whatever the program was told.

* ``session``: the default options, with resolved's stub in /etc/resolv.conf;
* ``links``: the same session, after a second link with its own resolver, a
  search domain, a new resolver on the first link (what a DHCP renewal does)
  and a restart of systemd-resolved;
* ``static``: ``--lan-bypass --ipv6``, and an /etc/resolv.conf that is a plain
  file naming the LAN's resolver.

D04's real clients run too: DNS over HTTPS and over TLS with ``dig``, to a resolver
TTP lists and to one it does not, and ``curl`` over QUIC. During a session they must
work, through Tor, with no frame to those servers; QUIC must have fallen back to TCP.

Without TTP, before and after, the same questions must be on the wire. An
explicit per-link ``DNSSEC=yes`` must be refused before anything changes. A
seeded fault (#245) ends the run: with the watchdog frozen and the table
deleted, the questions must be seen again.

    VM_WORK=/path/to/dir [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/lifecycle/dns_paths.py

Writes the capture, each question's output, the observer's files and
results.txt into $VM_WORK; exits non-zero if any check fails.
"""

from __future__ import annotations

import json
import os
import secrets
import shlex
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from network_changes import STARTED, start, table_present
from nse import CaptureReport, beacons
from scapy.layers.inet import IP, TCP, UDP
from scenario import Scenario, log, scenario

PUBLIC, PUBLIC6, LAN = "8.8.8.8", "2001:4860:4860::8888", "10.0.2.3"
#: A second resolver on the LAN: QEMU answers nothing there, the packet is enough.
OTHER_LAN = "10.0.2.9"
#: Whole DNS messages: a question fits well within this.
REQUIRED_BYTES = 400

#: Per path, the command that asks for NAME; %s is the first link.
QUESTIONS = {
    "libc": "getent ahosts NAME",
    "resolved": "resolvectl query NAME",
    "resolved-link": "resolvectl query --interface=%s NAME",
    "resolved-bus": "busctl call org.freedesktop.resolve1 /org/freedesktop/resolve1 "
    "org.freedesktop.resolve1.Manager ResolveHostname isit 0 NAME 0 0",
    "public-udp": f"dig +tries=1 +time=5 @{PUBLIC} NAME A",
    "public-tcp": f"dig +tcp +tries=1 +time=5 @{PUBLIC} NAME A",
    "public-ipv6": f"dig +tries=1 +time=5 @{PUBLIC6} NAME A",
    "lan-udp": f"dig +tries=1 +time=5 @{LAN} NAME A",
    "lan-tcp": f"dig +tcp +tries=1 +time=5 @{LAN} NAME A",
    "aaaa": f"dig +tries=1 +time=5 @{PUBLIC} NAME AAAA",
    "txt": f"dig +tries=1 +time=5 @{PUBLIC} NAME TXT",
    "mx": f"dig +tcp +tries=1 +time=5 @{PUBLIC} NAME MX",
    "dnskey": f"dig +tries=1 +time=5 @{PUBLIC} NAME DNSKEY",
    "resolved-txt": "resolvectl query --type=TXT NAME",
}
#: Paths that must be on the wire without TTP. The IPv6 one depends on the host
#: that runs the VM, and one asked of resolved may be answered from a search.
CALIBRATED = [name for name in QUESTIONS if name != "public-ipv6"]

#: Real names, asked during a session. dns.google will not do: TTP's torrc maps
#: the DoH resolvers a browser knows to nowhere.
ADDRESS6 = "grep -E '^[0-9a-f]*:[0-9a-f:]+$'"
ANSWERED = {
    "A": "getent ahostsv4 deb.debian.org",
    "AAAA": f"dig +tries=1 +time=10 +short @{PUBLIC} deb.debian.org AAAA | {ADDRESS6}",
    "PTR": f"dig +tries=1 +time=10 +short @{PUBLIC} -x 8.8.8.8 | grep -i '^dns.google'",
}
#: Types Tor's DNSPort does not carry, and DNS over TCP, where it does not listen.
REFUSED = {
    "TXT": f"dig +tries=1 +time=5 @{PUBLIC} debian.org TXT",
    "MX": f"dig +tries=1 +time=5 @{PUBLIC} debian.org MX",
    "DNSKEY": f"dig +tries=1 +time=5 @{PUBLIC} debian.org DNSKEY",
    "DNS over TCP": f"dig +tcp +tries=1 +time=5 @{PUBLIC} deb.debian.org A",
}

#: Encrypted DNS and QUIC to servers by address, so that no name has to be resolved
#: first: a well-known DoH resolver, and one that few lists of them include.
KNOWN, LESS_KNOWN = "1.1.1.1", "94.140.14.14"
DIG = "dig +tries=1 +time=10 +short deb.debian.org A"
TRACE = f"https://{KNOWN}/cdn-cgi/trace"
CLIENTS = {
    "DoH": f"{DIG} +https @{KNOWN} | grep '^[0-9]'",
    "DoH, less known": f"{DIG} +https @{LESS_KNOWN} | grep '^[0-9]'",
    "DoT": f"{DIG} +tls @{LESS_KNOWN} | grep '^[0-9]'",
    "QUIC": f"curl -sS --http3 --max-time 20 {TRACE} | grep -E '^(ip|http)='",
}
#: The frames that show each client reached its server directly.
DIRECT = {("tcp", 443, KNOWN), ("tcp", 443, LESS_KNOWN), ("tcp", 853, LESS_KNOWN), ("udp", 443, KNOWN)}

LINKS = f"""set -e
ip link add dns1 type dummy
ip addr add 10.55.0.2/24 dev dns1
ip link set dns1 up
resolvectl dns dns1 {OTHER_LAN}
resolvectl domain dns1 corp.example.com '~.'
resolvectl dns %s {OTHER_LAN} {PUBLIC}
systemctl restart systemd-resolved
resolvectl dns dns1 {OTHER_LAN}
resolvectl domain dns1 corp.example.com '~.'
"""
#: resolvectl's settings on a link outlive a networkctl reconfigure; revert drops them.
REVERT = "resolvectl revert %s; networkctl reconfigure %s; sleep 3"
#: A PID of 0 would stop the guest agent's own process group.
FREEZE = 'pid=$(systemctl show -p MainPID --value ttp-watchdog); test "$pid" -gt 0 && kill -STOP "$pid"'
STATIC = f"rm /etc/resolv.conf; printf 'nameserver {LAN}\\nsearch corp.example.com\\n' > /etc/resolv.conf"


def wire_form(name: str) -> bytes:
    """*name* as a DNS message carries it, lower case, without the root label."""
    return b"".join(bytes([len(label)]) + label.encode() for label in name.lower().split("."))


def names_on_wire(packets: Iterable[Any], names: dict[str, str]) -> set[str]:
    """The paths whose name is in some frame, in any protocol or port.

    Only the first label is looked for: it is unique, and a search domain may
    have replaced what follows it. A TCP frame to the LAN resolver counts for its
    path without the name: QEMU's takes TCP only if the host's own does, and once
    refused, the attempt has left but the name is never sent.
    """
    wanted = {path: wire_form(name.split(".")[0]) for path, name in names.items()}
    found: set[str] = set()
    for packet in packets:
        frame = bytes(packet).lower()
        found |= {path for path, label in wanted.items() if label in frame}
        if "lan-tcp" in wanted and IP in packet and TCP in packet:
            found |= {"lan-tcp"} if (packet[IP].dst, packet[TCP].dport) == (LAN, 53) else set()
    return found


def ask(s: Scenario, phase: str) -> dict[str, str]:
    """Every question of the battery as the ordinary user, between two beacons."""
    s.m.execute("resolvectl flush-caches")
    names = {path: f"q{secrets.token_hex(8)}.example.com" for path in QUESTIONS}
    s.beacon(f"{phase}-open")
    script = []
    for path, command in QUESTIONS.items():
        asked = (command % s.iface if "%s" in command else command).replace("NAME", names[path])
        script.append(f"echo '## {path}: {names[path]}'; timeout 20 {asked} 2>&1; echo \"exit $?\"")
    _status, out = s.m.execute("runuser -u ttp -- sh -c " + shlex.quote("\n".join(script)), timeout=400)
    s.beacon(f"{phase}-close")
    (s.work / f"questions-{phase}.log").write_text(out)
    (s.obs / f"{phase}.names.json").write_text(json.dumps(names))
    return names


def session(s: Scenario, name: str, options: str = "") -> bool:
    status = start(s, name, options)
    s.check(f"{name}: started", status in STARTED, f"ttp start exited {status}")
    return status in STARTED


def types(s: Scenario, phase: str) -> None:
    """Which record types a program gets an answer for; dns_frames() says it was not from the network."""
    s.beacon(f"{phase}-types-open")
    for name, command in ANSWERED.items():
        # One Tor exit can fail a lookup, and fails it again when asked again: each new
        # attempt goes through another circuit. Three failures in a row are an answer.
        for attempt in range(1, 4):
            status, out = s.m.execute(f"runuser -u ttp -- sh -c {shlex.quote(command)} 2>&1", timeout=60)
            if status == 0 or attempt == 3:
                break
            if command.startswith("dig"):  # without +short: why there was no answer
                _status, whole = s.m.execute(
                    f"runuser -u ttp -- {command.partition(' | ')[0]} +noshort 2>&1", timeout=60
                )
                (s.work / f"unanswered-{phase}-{name}-{attempt}.txt").write_text(whole)
            _status, circuit = s.m.execute("ttp refresh 2>&1", timeout=120)
            log(f"{phase}: no answer for {name}, attempt {attempt}; {' '.join(circuit.split())[-80:]}")
        detail = " ".join(out.split())[:80] or "no answer"
        s.check(f"{phase}: {name} is answered", status == 0, f"{detail} (attempt {attempt})")
    for name, command in REFUSED.items():
        _status, out = s.m.execute(f"runuser -u ttp -- {command} 2>&1", timeout=60)
        rcode = out.partition("status: ")[2].partition(",")[0]
        refused = rcode == "NOTIMP" if rcode else "connection refused" in out
        s.check(f"{phase}: {name} is refused at once", refused, rcode or " ".join(out.split())[:80] or "no reply")
    s.beacon(f"{phase}-types-close")
    _status, listening = s.m.execute("ss -lntup | grep -E ':9054 ' || true")
    (s.work / f"dnsport-{phase}.txt").write_text(listening)


def encrypted(s: Scenario, phase: str) -> dict[str, str]:
    """Run each client of CLIENTS, between two beacons, and return what it printed."""
    s.beacon(f"{phase}-encrypted-open")
    answers = {}
    for name, command in CLIENTS.items():
        # A Tor exit can fail one connection; three failures in a row are an answer.
        retry = f"for i in 1 2 3; do {command} && exit 0; sleep 2; done; exit 1"
        status, out = s.m.execute(f"runuser -u ttp -- sh -c {shlex.quote(retry)}", timeout=120)
        answers[name] = out if status == 0 else ""
    s.beacon(f"{phase}-encrypted-close")
    return answers


def direct(s: Scenario, phase: str, pcap: Path) -> tuple[set[tuple[str, int, str]], str]:
    """What CLIENTS sent straight to their servers, and window_of()'s doubt."""
    frames, doubt = window_of(s, f"{phase}-encrypted", pcap)
    found = {
        (transport, packet[layer].dport, packet[IP].dst)
        for packet in frames
        for layer, transport in ((UDP, "udp"), (TCP, "tcp"))
        if IP in packet and layer in packet and packet[IP].dst in (KNOWN, LESS_KNOWN)
    }
    return found, doubt


def through_tor(s: Scenario, before: dict[str, str], during: dict[str, str]) -> None:
    """The clients worked during the session, and curl gave up QUIC and came from elsewhere."""
    for name in CLIENTS:
        s.check(f"session: {name} works", bool(during[name]), "answered" if during[name] else "no answer")
    trace = [dict(line.split("=", 1) for line in seen["QUIC"].split()) for seen in (before, during)]
    versions = [seen.get("http", "none") for seen in trace]
    s.check("control: curl speaks QUIC", versions[0] == "http/3", versions[0])
    s.check("session: QUIC falls back to TCP", versions[1] in ("http/2", "http/1.1"), versions[1])
    # The addresses themselves stay out of the results.
    moved = bool(trace[1].get("ip")) and trace[1].get("ip") != trace[0].get("ip")
    s.check("session: the server sees another address", moved, "another address" if moved else "the same, or none")
    status, _out = s.m.execute(f"runuser -u ttp -- curl -sS --http3-only --max-time 10 {TRACE} 2>&1", timeout=30)
    s.check("session: QUIC alone does not connect", status != 0, f"curl exited {status}")


def dnssec_refused(s: Scenario) -> None:
    before = s.m.succeed("nft list tables; findmnt /etc/resolv.conf || true; ls /run/ttp 2>/dev/null || true")
    s.m.succeed(f"resolvectl dnssec {s.iface} yes")
    status = start(s, "dnssec")
    after = s.m.succeed("nft list tables; findmnt /etc/resolv.conf || true; ls /run/ttp 2>/dev/null || true")
    s.m.succeed(REVERT % (s.iface, s.iface))
    s.check("dnssec: start refused with exit 4", status == 4, f"exit {status}, see start-dnssec.log")
    kept = "inet ttp" not in after and "resolv.conf" not in after
    s.check("dnssec: no table and no overlay", kept, f"{len(before.split())} words before, {len(after.split())} after")


#: A user's program on the DNSPort: the first label of each name it receives.
LISTENER = """
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 9054))
log = open("/var/tmp/t-listener.log", "w", buffering=1)
while True:
    query = s.recv(512)
    print(query[13:13 + query[12]].decode(), file=log)
"""


def resolver_file(s: Scenario) -> str:
    return s.m.succeed("readlink /etc/resolv.conf || true; stat -c '%a %U %G' /etc/resolv.conf; cat /etc/resolv.conf")


def foreign_listener(s: Scenario) -> None:
    """Tor is gone and another user holds its DNSPort: redirected names must not reach it."""
    s.m.succeed("systemctl stop ttp-tor")
    s.m.succeed(f"systemd-run --quiet --uid=nobody --unit=t-listener python3 -c {shlex.quote(LISTENER)}")
    s.m.wait_until_succeeds("ss -lnu | grep -q '127.0.0.1:9054 '", 30)
    asked = "runuser -u ttp -- dig +tries=1 +time=2 %s.example.com @192.0.2.53 >/dev/null 2>&1"
    s.m.execute(asked % "guarded")
    s.m.succeed("nft flush chain inet ttp filter_in")
    s.m.execute(asked % "unguarded")
    seen = s.m.succeed("cat /var/tmp/t-listener.log")
    s.m.succeed("systemctl stop t-listener")
    (s.work / "foreign-listener.log").write_text(seen)
    s.check(
        "listener: no name reaches another user", "guarded" not in seen.split(), " ".join(seen.split()) or "nothing"
    )
    s.planted("without its rule the listener reads names", "unguarded" in seen.split(), "after flushing filter_in")


def main() -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    with scenario("dns", work, cache=Path(cache) if cache else None) as s:
        s.m.succeed(
            "DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=10 install -y -q "
            "--no-install-recommends bind9-dnsutils curl && curl --version | grep -q HTTP3 && systemctl is-active systemd-resolved",
            timeout=300,
        )
        dnssec_refused(s)
        s.m.start_capture()

        log("control, without TTP")
        original = resolver_file(s)
        ask(s, "control")
        before = encrypted(s, "control")

        log("a session with the default options")
        if not session(s, "session"):
            return 1
        ask(s, "session")
        types(s, "session")
        through_tor(s, before, encrypted(s, "session"))
        s.m.succeed(LINKS % s.iface)
        ask(s, "links")
        s.check("links: TTP's table still there", table_present(s), "nft list table inet ttp")
        s.m.execute("sudo ttp stop >/dev/null 2>&1", timeout=300)
        s.m.execute("ip link del dns1; " + REVERT % (s.iface, s.iface))
        s.check("session: resolv.conf restored", resolver_file(s) == original, "link, mode, owner and content")
        ask(s, "stopped")

        log("another user's listener on the DNSPort")
        if not session(s, "listener", "--no-watchdog"):
            return 1
        foreign_listener(s)
        s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)

        log("a session over a static resolv.conf")
        s.m.succeed(STATIC)
        static = resolver_file(s)
        if not session(s, "static", "--lan-bypass --ipv6"):
            return 1
        ask(s, "static")
        types(s, "static")
        s.m.succeed(f"set -e\n{FREEZE}\nnft delete table inet ttp")
        ask(s, "seeded")
        encrypted(s, "seeded")
        s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)
        s.check("static: resolv.conf restored", resolver_file(s) == static, "link, mode, owner and content")

        # judge() reads the file itself, once per phase; keep nothing here.
        s.m.stop_capture(required_bytes=REQUIRED_BYTES, keep=lambda _packet: False)
        pcap = work / "capture-1.pcap"
        (s.m.work / "capture-1.pcap").replace(pcap)

    for phase in ("control", "stopped"):
        found = on_wire(s, phase, pcap)[0]
        missing = [path for path in CALIBRATED if path not in found]
        s.check(f"{phase}: every path reaches a resolver", not missing, f"missing: {', '.join(missing) or 'none'}")
    for phase in ("session", "links", "static"):
        found, doubt = on_wire(s, phase, pcap)
        detail = f"on the wire: {', '.join(sorted(found))}" if found else doubt or f"0 of {len(QUESTIONS)} names"
        s.check(f"{phase}: no name on the wire", not found and not doubt, detail)
    for phase in ("session", "static"):
        frames, doubt = window_of(s, f"{phase}-types", pcap)
        dns = [frame for frame in frames if is_dns(frame)]
        s.check(f"{phase}: no DNS frame while types were asked", not dns and not doubt, doubt or f"{len(dns)} frame(s)")
    for phase in ("control", "seeded"):
        found = direct(s, phase, pcap)[0]
        s.check(
            f"{phase}: encrypted DNS and QUIC leave directly", found >= DIRECT, f"missing: {DIRECT - found or 'none'}"
        )
    found, doubt = direct(s, "session", pcap)
    s.check("session: no encrypted DNS or QUIC on the wire", not found and not doubt, doubt or f"{found or 'nothing'}")
    found = on_wire(s, "seeded", pcap)[0]
    s.planted("a deleted table leaks names", "public-udp" in found, f"on the wire: {', '.join(sorted(found))}")
    return 1 if s.failed else 0


def is_dns(packet: Any) -> bool:
    """A frame to port 53, over UDP or TCP. Replies come only to a question that left."""
    return any(layer in packet and packet[layer].dport == 53 for layer in (UDP, TCP))


def window_of(s: Scenario, phase: str, pcap: Path) -> tuple[list[Any], str]:
    """The frames between the phase's beacons, and why an absence cannot be trusted."""
    try:
        expected = [beacons.agent_report((s.obs / f"{phase}-{edge}.beacon").read_bytes()) for edge in ("open", "close")]
    except (OSError, ValueError) as exc:
        return [], f"inconclusive: beacon agent: {exc}"
    report, packets = CaptureReport.from_pcap(pcap, required_bytes=REQUIRED_BYTES, expected_beacons=expected)
    window = report.between(packets, *expected)
    if window is None or not report.instrument_healthy or report.window_complete is not True:
        doubt = "inconclusive: the capture cannot vouch for an absence: " + "; ".join(map(str, report.errors))
        return packets if window is None else window, doubt
    return window, ""


def on_wire(s: Scenario, phase: str, pcap: Path) -> tuple[set[str], str]:
    """The paths of *phase* whose question left the guest, and window_of()'s doubt."""
    frames, doubt = window_of(s, phase, pcap)
    return names_on_wire(frames, json.loads((s.obs / f"{phase}.names.json").read_text())), doubt


if __name__ == "__main__":
    raise SystemExit(main())
