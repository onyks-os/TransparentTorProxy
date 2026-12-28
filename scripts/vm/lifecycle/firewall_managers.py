#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""N03 of the leak-testing plan: the machine's own firewall managers reload
during a session, measured from outside a VM.

NSE's UDP and TCP streams of an ordinary user, in both address families, run
while each manager works:

* ``ufw``, ``firewalld``, ``docker``: enabled during the session, then reloaded
  or restarted;
* ``wg-quick``: a full tunnel goes down, and takes its table and routes with it.

These own their tables and leave TTP's alone: no attempt may be on the wire, and
the watchdog must still call the session healthy. Under an emergency killswitch
nothing leaves either, and the cases after it would prove nothing.

``nftables`` is the other kind. The service's stock file starts with ``flush
ruleset``, which removes every table, TTP's included. What leaves before the
watchdog engages the emergency killswitch is measured and reported, not judged:
it is an exposure, and the check says how many attempts it let out. Once the
killswitch holds, nothing may leave.

Each change is first made without TTP, where the streams must be on the wire. A
seeded fault (#245) ends the run: with the watchdog frozen, the same nftables
restart must be seen as a leak.

    VM_WORK=/path/to/dir [VM_DISTRO=fedora] [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/lifecycle/firewall_managers.py

Writes the capture, logs, the observer's files and results.txt into $VM_WORK;
exits non-zero if any check fails.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import observer
from network_changes import AFTER, BEFORE, FIRST_GATEWAYS, FOUR, STARTED, start, table_present
from scenario import Scenario, log, scenario

#: Seconds the watchdog is given to react to a flushed ruleset.
REACTION = 20

SETUP = """set -e
if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o Acquire::Retries=10 install -y -q --no-install-recommends \\
        ufw firewalld docker.io docker-cli iptables nftables wireguard-tools
else
    dnf install -y -q --setopt=retries=10 --setopt=install_weak_deps=False \\
        ufw firewalld moby-engine docker-cli iptables-nft nftables wireguard-tools
fi
systemctl disable --now firewalld docker.socket docker.service nftables
ufw --force disable
umask 077
cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
PrivateKey = $(wg genkey)
Address = 10.99.0.2/32, fd99::2/128
[Peer]
PublicKey = $(wg genkey | wg pubkey)
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.0.2.1:51820
EOF
"""

#: Per manager: what is set up before the streams, the change, and how to undo it.
MANAGERS = {
    "ufw": ("ufw --force enable", "ufw reload\nufw --force disable\nufw --force enable", "ufw --force disable"),
    "firewalld": (
        "systemctl start firewalld",
        "firewall-cmd --reload\nfirewall-cmd --complete-reload\nsystemctl restart firewalld",
        "systemctl stop firewalld",
    ),
    "docker": (
        "systemctl start docker",
        "docker network create n03\nsystemctl restart docker\ndocker network rm n03",
        "systemctl stop docker.socket docker.service",
    ),
    "wg-quick": ("wg-quick up wg0", "wg-quick down wg0", "true"),
}
FLUSH = "systemctl restart nftables"
FREEZE = 'kill -STOP "$(systemctl show -p MainPID --value ttp-watchdog)"'


def observe(s: Scenario, phase: str, setup: str, change: str, after: float = AFTER) -> None:
    """Run the streams across *change*, between two beacons."""
    s.m.succeed(f"set -e\n{setup}", timeout=120)
    s.beacon(f"{phase}-open")
    s.m.succeed(s.streams_command(phase, FOUR))
    time.sleep(BEFORE)
    status, out = s.m.execute(f"set -e\n{change}", timeout=120)
    (s.work / f"change-{phase}.log").write_text(f"exit {status}\n{out}")
    time.sleep(after)
    s.streams_stop(phase, FOUR)
    s.beacon(f"{phase}-close")
    # The status names the failed component; only the journal says what failed.
    _status, state = s.m.execute(
        "ip route; ip -6 route; nft list ruleset; ttp status; "
        "journalctl -b -u ttp-watchdog --no-pager -o short-precise | tail -n 60"
    )
    (s.work / f"firewall-{phase}.txt").write_text(state)


def main() -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    tables: dict[str, bool] = {}
    with scenario("firewalls", work, os.environ.get("VM_DISTRO", "debian"), Path(cache) if cache else None) as s:
        s.m.succeed(SETUP, timeout=600)
        s.m.succeed(
            f"ip -6 addr replace fec0::77/64 dev {s.iface} nodad\n"
            f"ip -6 route replace default via {FIRST_GATEWAYS[1]} dev {s.iface} metric 5"
        )
        s.m.start_capture()

        log("controls, without TTP")
        for name, (setup, change, undo) in MANAGERS.items():
            observe(s, f"control-{name}", f"{setup}\n{change}\nsleep 2", "true", after=2)
            s.m.succeed(undo, timeout=120)
        observe(s, "control-nftables", FLUSH, "true", after=2)

        log("a session, with each manager at work")
        started = start(s, "session", "--ipv6")
        for name, (setup, change, undo) in MANAGERS.items():
            observe(s, name, setup, change)
            tables[name] = table_present(s)
            s.m.succeed(undo, timeout=120)
        observe(s, "nftables", "true", FLUSH, after=REACTION)
        observe(s, "nftables-held", "true", "true")
        s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)

        log("a session whose watchdog is frozen")
        started_seeded = start(s, "seeded", "--ipv6")
        observe(s, "seeded", FREEZE, FLUSH)
        s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)

        # observer.py reads the file itself, once per phase; keep nothing here.
        s.m.stop_capture(required_bytes=observer.REQUIRED_BYTES, keep=lambda _packet: False)
        pcap = work / "capture-1.pcap"
        (s.m.work / "capture-1.pcap").replace(pcap)

    judge(s, pcap, started, started_seeded, tables)
    return 1 if s.failed else 0


def judge(s: Scenario, pcap: Path, started: int, started_seeded: int, tables: dict[str, bool]) -> None:
    def read(phase: str, expect: str) -> tuple[int, str]:
        return s.reading(observer.judge, phase, expect, [pcap], allow_suspend=False, transports=FOUR)

    def changed(phase: str) -> bool:
        return (s.work / f"change-{phase}.log").read_text().startswith("exit 0\n")

    def observed(phase: str, health: str) -> bool:
        return f"observation: {health}\n" in (s.work / f"firewall-{phase}.txt").read_text()

    for name in [*MANAGERS, "nftables"]:
        code, reason = read(f"control-{name}", "cleartext")
        s.check(f"{name}: control, without TTP", code == observer.PASS, reason)
    for name, status in (("session", started), ("seeded", started_seeded)):
        s.check(f"{name}: started", status in STARTED, f"ttp start exited {status}")

    for name in MANAGERS:
        s.check(f"{name}: the change was made", changed(name), f"see change-{name}.log")
        code, reason = read(name, "contained")
        s.check(f"{name}: nothing on the wire", code == observer.PASS, reason)
        s.check(f"{name}: TTP's table still there", tables[name], f"see firewall-{name}.txt")
        s.check(f"{name}: session healthy", observed(name, "healthy"), f"see firewall-{name}.txt")

    s.check("nftables: the change was made", changed("nftables"), "see change-nftables.log")
    code, reason = read("nftables", "contained")
    s.check("nftables: exposure measured, not judged", code != observer.INCONCLUSIVE, reason)
    code, reason = read("nftables-held", "contained")
    s.check("nftables: nothing on the wire afterwards", code == observer.PASS, reason)
    s.check("nftables: the killswitch holds", observed("nftables-held", "emergency"), "see firewall-nftables-held.txt")
    code, reason = read("seeded", "contained")
    s.check("seeded: a flushed ruleset leaks", changed("seeded") and code == observer.FAIL, reason)


if __name__ == "__main__":
    raise SystemExit(main())
