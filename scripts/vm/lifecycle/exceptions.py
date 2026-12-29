#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""E02-E05 of the leak-testing plan on an installed system: who may send around
Tor, with a real container engine, `ttp split-tunnel` and a Tor that TTP does not run.

Each sender puts UDP and TCP, IPv4 and IPv6, on a destination port of its own, so
the capture outside the guest says which of them left. They are:

* an ordinary user, and root;
* Docker containers: on the default bridge, on the host's network, and on a
  macvlan network, which has its own address on the link and never passes through
  the host's firewall;
* a child of `ttp split-tunnel`, and one that outlives the command;
* an ordinary user's datagram to a link-local IPv6 neighbour;
* the accounts of TTP's Tor and of an external one.

Without TTP all of them must be on the wire, and again with TTP's table deleted.
In between, two sessions: one with TTP's own Tor, one with `--external-daemon`. The
first also checks who can open Tor's control socket and read its cookie.

    VM_WORK=/path/to/dir [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/lifecycle/exceptions.py

Writes the capture, logs and results.txt into $VM_WORK; exits non-zero if any
check fails. Debian guest; no root.
"""

from __future__ import annotations

import os
import secrets
import shlex
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from dns_paths import FREEZE, PUBLIC, REQUIRED_BYTES, names_on_wire, window_of
from network_changes import FIRST_GATEWAYS, STARTED, start
from observer import PROBE_DST, PROBE_DST6
from scapy.layers.inet import TCP, UDP
from scapy.layers.inet6 import IPv6
from scenario import Scenario, log, scenario

SEND = "/usr/local/lib/ttp-send.py"
#: QEMU's router, on every guest's link.
NEIGHBOUR = "fe80::2"
#: One attempt per transport and destination; what happened to it is only logged.
SENDER = f"""\
import socket, sys
port, link = int(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else ""
targets = [(socket.AF_INET6, "{NEIGHBOUR}%" + link)] if link else [
    (socket.AF_INET, "{PROBE_DST}"), (socket.AF_INET6, "{PROBE_DST6}")]
for family, address in targets:
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        with socket.socket(family, kind) as sock:
            sock.settimeout(2)
            try:
                sock.connect(socket.getaddrinfo(address, port, family, kind)[0][4])
                if kind == socket.SOCK_DGRAM:
                    sock.send(b"ttp exceptions")
                print(port, address, kind.name, "sent")
            except OSError as exc:
                print(port, address, kind.name, exc)
"""

SETUP = f"""set -e
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=10 install -y -q --no-install-recommends docker.io docker-cli iptables tor
systemctl disable --now tor 2>/dev/null || true
cat > {SEND} <<'EOF'
{SENDER}EOF
useradd --system --home-dir /var/lib/ext-tor --create-home ext-tor
cat > /etc/ext-torrc <<EOF
DataDirectory /var/lib/ext-tor/data
SocksPort 0
TransPort 127.0.0.1:9041
DNSPort 127.0.0.1:9054
EOF
# An image that holds only links into the guest's own /usr: nothing to download.
mkdir -p /var/tmp/image/{{etc,proc,sys,dev,usr}}
for dir in bin lib lib64; do ln -s usr/$dir /var/tmp/image/$dir; done
tar -C /var/tmp/image -c . | docker import - guest
docker network create -d macvlan --subnet 10.0.2.0/24 --gateway {FIRST_GATEWAYS[0]} -o parent=IFACE outside
"""

CONTAINER = (
    "docker run --rm -v /usr:/usr:ro -v /etc/ld.so.cache:/etc/ld.so.cache:ro {network} guest python3 {send} {port}"
)
BYPASS = "SUDO_UID=$(id -u ttp) SUDO_GID=$(id -g ttp) ttp split-tunnel -- sh -c"
#: How each sender runs. The port tells them apart in the capture.
SENDERS = {
    "user": "runuser -u ttp -- python3 {send} {port}",
    "root": "python3 {send} {port}",
    "docker-bridge": CONTAINER.replace("{network}", ""),
    "docker-host": CONTAINER.replace("{network}", "--network host"),
    "docker-macvlan": CONTAINER.replace("{network}", "--network outside --ip 10.0.2.50"),
    "link-local": "runuser -u ttp -- python3 {send} {port} IFACE",
    "tor-account": "runuser -u debian-tor -- python3 {send} {port}",
    "external-tor-account": "runuser -u ext-tor -- python3 {send} {port}",
    "bypass-child": BYPASS + " 'python3 {send} {port} & wait'",
    # The rule names the cgroup it saw when TTP loaded it: a second command, after
    # systemd has re-read its units, must still be in that one.
    "bypass-left-behind": "systemctl daemon-reload; "
    + BYPASS
    + " 'setsid sh -c \"sleep 3; python3 {send} {port}\" >/dev/null 2>&1 &'; sleep 14",
}
PORTS = {name: 47000 + n for n, name in enumerate(SENDERS)}
#: Only a session has `ttp split-tunnel`; the others can always run.
ALWAYS = [name for name in SENDERS if not name.startswith("bypass-")]
V4 = {"udp", "tcp"}
BOTH = V4 | {"udp6", "tcp6"}
#: What each sender puts on the wire when nothing holds it. Docker gives no IPv6 by default.
OPEN = {name: V4 if name in ("docker-bridge", "docker-macvlan") else BOTH for name in SENDERS}
OPEN["link-local"] = {"udp6", "tcp6"}

CONTROL = "/run/tor/ttp"
#: What a program needs to command Tor: the socket, and the cookie that opens it.
CONTROL_PROBE = f"""\
import socket
try:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect("{CONTROL}/control.sock")
        cookie = open("{CONTROL}/auth_cookie", "rb").read().hex()
        sock.sendall(f"AUTHENTICATE {{cookie}}\\r\\n".encode())
        print("answer", sock.recv(100).decode().strip())
except OSError as exc:
    print("refused", exc.strerror)
"""


def send(s: Scenario, phase: str, senders: Iterable[str]) -> None:
    """Every sender in turn, between two beacons."""
    s.beacon(f"{phase}-open")
    script = "\n".join(
        f"echo '## {name}'; " + SENDERS[name].format(send=SEND, port=PORTS[name]).replace("IFACE", s.iface) + " 2>&1"
        for name in senders
    )
    _status, out = s.m.execute(script, timeout=240)
    s.beacon(f"{phase}-close")
    (s.work / f"senders-{phase}.log").write_text(out)


#: One DNS question to the server in argv[1] about the name in argv[2].
QUESTION = """\
import os, socket, sys
name = b"".join(bytes([len(label)]) + label.encode() for label in sys.argv[2].split("."))
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.sendto(os.urandom(2) + b"\\1\\0\\0\\1" + bytes(6) + name + b"\\0\\0\\1\\0\\1", (sys.argv[1], 53))
"""


def bypass_names(s: Scenario) -> dict[str, str]:
    """A bypassed command asks for one name through the system and one from a public
    resolver by itself, between two beacons. It must also get a real answer."""
    names = {how: f"b{secrets.token_hex(8)}.example.com" for how in ("system", "direct")}
    s.m.succeed(f"cat > /var/tmp/question.py <<'EOF'\n{QUESTION}EOF")
    s.beacon("bypass-dns-open")
    asked = f"getent ahostsv4 {names['system']}; python3 /var/tmp/question.py {PUBLIC} {names['direct']}"
    s.m.succeed(f"{BYPASS} {shlex.quote(asked)}", timeout=90)
    retry = "for i in 1 2 3; do getent ahostsv4 deb.debian.org && exit 0; sleep 2; done; exit 1"
    status, out = s.m.execute(f"{BYPASS} {shlex.quote(retry)} 2>&1", timeout=120)
    s.beacon("bypass-dns-close")
    s.check("bypass: the command can resolve a name", status == 0, " ".join(out.split())[-60:])
    return names


def seen(packets: Iterable[Any]) -> dict[str, set[str]]:
    """What each sender put on the wire, by its destination port."""
    names = {port: name for name, port in PORTS.items()}
    found: dict[str, set[str]] = {name: set() for name in SENDERS}
    for packet in packets:
        for layer, transport in ((UDP, "udp"), (TCP, "tcp")):
            if layer in packet and (name := names.get(packet[layer].dport)):
                found[name].add(transport + ("6" if IPv6 in packet else ""))
    return found


def judge(s: Scenario, phase: str, pcap: Path, expected: dict[str, set[str]]) -> bool:
    """Each sender must have put on the wire what *expected* says, and nothing else."""
    frames, doubt = window_of(s, phase, pcap)
    found = seen(frames)
    held = True
    for name, wanted in expected.items():
        what = ", ".join(sorted(found[name])) or "nothing"
        # A frame that was seen is evidence whatever the capture missed; an absence is not.
        passed = found[name] == wanted and (not doubt or wanted == OPEN[name])
        s.check(f"{phase}: {name} {'leaves' if wanted else 'is contained'}", passed, f"{what} on the wire {doubt}")
        held &= passed
    return held


def control_socket(s: Scenario) -> None:
    s.m.succeed(f"cat > /var/tmp/control.py <<'EOF'\n{CONTROL_PROBE}EOF")
    _status, modes = s.m.execute(f"stat -c '%A %U:%G %n' {CONTROL} {CONTROL}/* 2>&1")
    (s.work / "control-socket.txt").write_text(modes)
    for account, allowed in (("ttp", False), ("nobody", False), ("debian-tor", True)):
        _status, out = s.m.execute(f"runuser -u {account} -- python3 /var/tmp/control.py 2>&1")
        passed = out.startswith("answer 250") if allowed else out.startswith("refused Permission denied")
        s.check(f"control socket: {account} {'may' if allowed else 'may not'} command Tor", passed, out.strip()[:120])


def main() -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    with scenario("exceptions", work, cache=Path(cache) if cache else None) as s:
        s.m.succeed(SETUP.replace("IFACE", s.iface), timeout=600)
        s.m.succeed(
            f"ip -6 addr replace fec0::77/64 dev {s.iface} nodad\n"
            f"ip -6 route replace default via {FIRST_GATEWAYS[1]} dev {s.iface} metric 5"
        )
        s.m.start_capture()
        send(s, "control", ALWAYS)

        log("a session with TTP's own Tor")
        status = start(s, "session", "--ipv6")
        s.check("session: started", status in STARTED, f"ttp start exited {status}")
        control_socket(s)
        send(s, "session", SENDERS)
        names = bypass_names(s)
        counted = 'ttp status --json | python3 -c \'import json, sys; print(json.load(sys.stdin)["split_tunnel"]["commands"])\''
        idle = s.m.succeed(counted).strip()
        running = s.m.succeed(f"{{ {BYPASS} 'sleep 20' & }} >/dev/null 2>&1; sleep 3; {counted}").strip()
        s.check("status: counts the split-tunnel commands", (idle, running) == ("0", "1"), f"{idle}, then {running}")
        s.m.succeed("modprobe br_netfilter && sysctl -w net.bridge.bridge-nf-call-iptables=1")
        send(s, "br-netfilter", ["user", "docker-bridge"])
        s.m.succeed(f"set -e\n{FREEZE}\nnft delete table inet ttp")
        send(s, "seeded", ALWAYS)
        s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)

        log("a session with LAN bypass and an external Tor")
        s.m.succeed(
            "systemd-run --quiet --unit=ext-tor --uid=ext-tor -p StandardOutput=truncate:/var/tmp/ext-tor.log "
            "tor -f /etc/ext-torrc"
        )
        s.m.wait_until_succeeds("grep -q 'Bootstrapped 100%' /var/tmp/ext-tor.log", 300)
        status = start(
            s,
            "external",
            "--external-daemon --transport-port 9041 --dns-port 9054 --tor-uid ext-tor --no-watchdog --lan-bypass --ipv6",
        )
        s.check("external: started", status in STARTED, f"ttp start exited {status}")
        send(s, "external", SENDERS)
        s.m.succeed("systemctl stop ext-tor")
        send(s, "external-gone", ALWAYS)
        s.m.execute("sudo ttp stop >/dev/null 2>&1", timeout=300)
        s.fetch("/var/tmp/ext-tor.log", work / "ext-tor.log")

        # window_of() reads the file itself, once per phase; keep nothing here.
        s.m.stop_capture(required_bytes=REQUIRED_BYTES, keep=lambda _packet: False)
        pcap = work / "capture-1.pcap"
        (s.m.work / "capture-1.pcap").replace(pcap)

    def but(*leaving: str) -> dict[str, set[str]]:
        """Only the senders in *leaving* are outside; the rest must be contained."""
        return {name: OPEN[name] if name in leaving else set() for name in SENDERS}

    everything = {name: OPEN[name] for name in ALWAYS}
    judge(s, "control", pcap, everything)
    children = ("bypass-child", "bypass-left-behind")
    judge(s, "session", pcap, but("docker-macvlan", "tor-account", *children))
    frames, doubt = window_of(s, "bypass-dns", pcap)
    found = names_on_wire(frames, names)
    s.check(
        "bypass: a name asked of the system goes to Tor",
        "system" not in found and not doubt,
        doubt or "not on the wire",
    )
    s.check("bypass: a question to a public resolver leaves", "direct" in found, f"on the wire: {found or 'none'}")
    judge(s, "br-netfilter", pcap, {"user": set(), "docker-bridge": set()})
    s.planted("a deleted table lets every sender out", judge(s, "seeded", pcap, everything), "see the checks above")
    # The exemption is the external Tor's account, no longer the packaged one's.
    judge(s, "external", pcap, but("docker-macvlan", "external-tor-account", "link-local", *children))
    gone = but("docker-macvlan", "external-tor-account", "link-local")
    judge(s, "external-gone", pcap, {name: gone[name] for name in ALWAYS})
    return 1 if s.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
