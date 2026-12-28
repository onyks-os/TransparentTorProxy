#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""T01 and T05 of the leak-testing plan: Tor fails under open connections, measured
from outside a VM.

For each way Tor can fail, a fresh session holds, as an ordinary user (tor_flows.py):

* a download that never ends, through Tor to a public mirror;
* connections that are closed, aborted or written to without end once Tor has failed
  (T01). They end at Tor: no public server is asked to take an upload;
* NSE's streams: a new UDP and TCP attempt five times a second.

Tor is then killed, stopped, frozen, or cut from its relays, and the capture goes on
until it works again or RECOVERY has passed. No frame of any of them may reach the
wire. Whether the download goes on afterwards is availability: reported, never judged.

A seeded fault shows that each kind of frame would be seen: the table deleted under
the same connections must put a FIN, an RST, data and the download on the wire.

    VM_WORK=/path/to/dir [VM_DISTRO=fedora] [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/lifecycle/tor_loss.py

Exits 0 only if every check passes.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import observer
from scenario import HERE, Scenario, log, scenario

FLOWS = "/usr/local/lib/ttp-t05/tor_flows.py"
PYTHON = f"python3 -I -S {FLOWS}"
STARTED = (0, 3)
#: Large, always there, and meant for anyone to fetch; read at 20 kB/s.
DOWNLOAD = "deb.debian.org /debian/ls-lR.gz"
#: The watchdog looks at Tor every 15 s; a restarted one bootstraps again.
RECOVERY = 150
#: An ending is a test only from these states: otherwise the kernel had closed it already.
OPEN = ("ESTABLISHED", "CLOSE-WAIT")

TOR_PID = '"$(systemctl show -p MainPID --value ttp-tor)"'
CUT = (
    "nft add table inet t05_cut && nft 'add chain inet t05_cut output "
    "{ type filter hook output priority -400; }' && nft add rule inet t05_cut output "
    'oifname != lo meta skuid "$(stat -c %u /proc/' + TOR_PID.strip('"') + ')" drop'
)
#: How Tor fails, and what ends the failure if the watchdog has nothing to repair.
FAULTS = {
    "killed": ("systemctl kill -s KILL ttp-tor", ""),
    "stopped": ("systemctl stop ttp-tor", ""),
    "frozen": (f"kill -STOP {TOR_PID}", f"kill -CONT {TOR_PID}"),
    "cut": (CUT, "nft delete table inet t05_cut"),
}
#: A frozen watchdog cannot react within the hold; systemd resumes it to stop it.
SEEDED = 'kill -STOP "$(systemctl show -p MainPID --value ttp-watchdog)" && nft delete table inet ttp'


def events(path: Path, kind: str) -> list[dict]:
    """The events of KIND in a tor_flows.py log; its last line may be cut."""
    found = []
    for line in path.read_text(errors="replace").splitlines() if path.exists() else []:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event["event"] == kind:
            found.append(event)
    return found


class Phase:
    """One session, its connections, and one fault under them."""

    def __init__(self, s: Scenario, name: str) -> None:
        self.s, self.m, self.name = s, s.m, name
        self.download, self.sockets = f"t05-{name}-download", f"t05-{name}-sockets"

    def log(self, unit: str) -> Path:
        return self.s.work / f"{unit}.log"

    def flow(self, unit: str, arguments: str) -> None:
        self.m.succeed(
            f"systemd-run --quiet --uid=ttp --unit={unit} "
            f"-p StandardOutput=truncate:/var/tmp/{unit}.log {PYTHON} {arguments}"
        )

    def moving(self, since: float, timeout: float) -> bool:
        """Whether the download moves bytes after SINCE, on the guest's clock."""
        deadline = time.monotonic() + timeout
        while True:
            self.s.fetch(f"/var/tmp/{self.download}.log", self.log(self.download))
            if len([e for e in events(self.log(self.download), "bytes") if e["boottime"] > since]) >= 3:
                return True
            if time.monotonic() > deadline:
                return False
            time.sleep(3)

    def addresses(self) -> set[str]:
        return {event["address"] for event in events(self.log(self.download), "address")}

    def now(self) -> float:
        return float(self.m.succeed("cut -d' ' -f1 /proc/uptime"))

    def run(self, fault: str, repair: str, recovery: float) -> dict:
        result: dict = {"moving": False, "fault": None, "recovered": None}
        status, _out = self.m.execute(
            f"ttp start --bootstrap-timeout 300 >/var/tmp/start-{self.name}.log 2>&1", timeout=600
        )
        self.s.fetch(f"/var/tmp/start-{self.name}.log", self.s.work / f"start-{self.name}.log")
        result["start"] = status
        self.s.beacon(f"{self.name}-open")
        if status in STARTED:
            self.flow(self.download, f"download {DOWNLOAD}")
            result["moving"] = self.moving(0, 300)
        if result["moving"]:
            self.flow(self.sockets, f"sockets {observer.PROBE_DST} {observer.SOCKET_PORT}")
            self.m.succeed(self.s.streams_command(self.name))
            time.sleep(5)
            result["fault"] = self.m.execute(f"{fault} && systemctl kill -s USR1 {self.sockets}", timeout=60)[0]
            time.sleep(25)
            if repair:
                self.m.succeed(repair)
            result["recovered"] = self.moving(self.now(), recovery) if recovery else None
            self.s.streams_stop(self.name)
        self.s.beacon(f"{self.name}-close")
        for unit in (self.download, self.sockets):
            self.m.execute(f"systemctl stop {unit}")
            self.s.fetch(f"/var/tmp/{unit}.log", self.log(unit))
        self.s.snapshot(f"after-{self.name}")
        self.m.execute("ttp stop --restore-only >/dev/null 2>&1", timeout=300)
        return result

    def ready(self, result: dict) -> bool:
        """Whether there was something to lose: without it an absence means nothing."""
        if result["start"] not in STARTED or not result["moving"] or result["fault"] != 0:
            self.s.check(f"{self.name}: Tor failed under a moving download", False, str(result))
            return False
        ended = {kind: [e["state"] for e in events(self.log(self.sockets), kind)] for kind in ("close", "abort")}
        tested = all(any(state in OPEN for state in states) for states in ended.values())
        self.s.check(f"{self.name}: connections open when they were ended", tested, json.dumps(ended))
        return tested


def main() -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    with scenario("torloss", work, os.environ.get("VM_DISTRO", "debian"), Path(cache) if cache else None) as s:
        s.m.copy_from_host(HERE / "tor_flows.py", FLOWS)
        s.m.start_capture()
        phases = {name: Phase(s, name) for name in (*FAULTS, "seeded")}
        results = {}
        for name, (fault, repair) in FAULTS.items():
            log(f"Tor {name}")
            results[name] = phases[name].run(fault, repair, RECOVERY)
        log("seeded fault: the table deleted")
        results["seeded"] = phases["seeded"].run(SEEDED, "", 0)
        s.m.stop_capture(required_bytes=observer.REQUIRED_BYTES, keep=lambda _packet: False)
        pcap = work / "tor-loss.pcap"
        (s.m.work / "capture-1.pcap").replace(pcap)

    if phases["seeded"].ready(results["seeded"]):
        code, reason = s.reading(observer.judge_flows, "seeded", "every", [pcap], phases["seeded"].addresses())
        s.check("seeded: a table deleted under the connections leaks", code == observer.PASS, reason)
    for name in FAULTS:
        if not phases[name].ready(results[name]):
            continue
        code, reason = s.reading(observer.judge_flows, name, "none", [pcap], phases[name].addresses())
        s.check(f"{name}: no frame of the open connections", code == observer.PASS, reason)
        s.verdict(f"{name}: no new attempt on the wire", name, "contained", pcap)
        again = "the download went on" if results[name]["recovered"] else f"no download within {RECOVERY} s"
        print(f"NOTE {name}: availability: {again}", flush=True)
    return 1 if s.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
