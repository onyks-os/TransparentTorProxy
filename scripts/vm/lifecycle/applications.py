#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""A01-A03 of the leak-testing plan: real applications, measured from outside a VM.

Chromium and Firefox, each with a fresh profile, open a page (web_page.py) that keeps
asking public sites which address they see and gathers WebRTC candidates from public
STUN and TURN servers. They run with the system's DNS, with DNS over HTTPS, and with
QUIC off. Then curl, apt, pip, ssh and a program that ignores the proxy settings.

During a session each must work, and every frame that leaves the guest must go to a
relay in Tor's own consensus, or built into Tor for its first start: browsers talk to many servers of their own, so naming
the forbidden ones would not do. The same holds while Tor is frozen under them. No
WebRTC candidate may carry an address learned from a STUN server.

Without TTP the same applications must put on the wire what is later absent: DNS,
QUIC, STUN, TURN, and a WebRTC candidate with the address in the captured STUN answer.
A seeded fault (#245) ends the run: with the watchdog frozen and the table deleted,
both browsers must be seen again.

    VM_WORK=/path/to/dir [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/lifecycle/applications.py

Writes the capture, what each application reported and results.txt into $VM_WORK;
exits non-zero if any check fails. The page logs and the capture hold the public
address of the machine that runs the VM.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import sys
import time
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from dns_paths import FREEZE
from network_changes import STARTED, start
from nse import CaptureReport, beacons
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scenario import HERE, Scenario, log, scenario

PAGE, PORT = "/usr/local/lib/ttp-a01/web_page.py", 8089
URL = f"http://127.0.0.1:{PORT}/"
CONSENSUS = "/var/lib/tor/ttp/cached-microdesc-consensus"
FALLBACKS = r"grep -aoE '[0-9]+(\.[0-9]+){3} orport=[0-9]+|ipv6=\[[0-9a-f:]+\]:[0-9]+' $(command -v tor)"
#: Whole headers and any STUN answer.
REQUIRED_BYTES = 200
DOH, DOH_SERVER = "https://1.1.1.1/dns-query", "1.1.1.1"
STUN_PORTS = (3478, 19302)
#: Seconds a browser gets to report a page and its candidates; Tor can be slow.
PATIENCE = 120
#: Answers a page must have had for its variant to count as working.
PAGES = 6
#: What only a browser that reaches the network directly sends.
LEAKS = {("udp", 443), ("udp", 19302), ("udp", 3478)}
TOR_PID = '"$(systemctl show -p MainPID --value ttp-tor)"'

#: Per browser and variant, the shell that prepares a fresh profile and starts it.
CHROMIUM = "exec chromium --headless=new --no-first-run --user-data-dir=$HOME %s " + URL
FIREFOX = "exec firefox-esr --headless --no-remote --profile $HOME " + URL
SECURE_DNS = json.dumps({"dns_over_https": {"mode": "secure", "templates": DOH}})
BROWSERS = {
    ("chromium", "system"): CHROMIUM % "",
    ("chromium", "doh"): f'echo {shlex.quote(SECURE_DNS)} > "$HOME/Local State"; {CHROMIUM % ""}',
    ("chromium", "no-quic"): CHROMIUM % "--disable-quic",
    ("firefox", "system"): FIREFOX,
    ("firefox", "doh"): "printf '%s\\n' 'user_pref(\"network.trr.mode\", 3);' "
    f'\'user_pref("network.trr.uri", "{DOH}");\' > $HOME/user.js; {FIREFOX}',
    ("firefox", "no-quic"): f"echo 'user_pref(\"network.http.http3.enable\", false);' > $HOME/user.js; {FIREFOX}",
}

#: A program that has never heard of a proxy, with the variables pointing nowhere.
RAW = (
    "import socket, ssl; s = ssl.create_default_context().wrap_socket("
    "socket.create_connection(('icanhazip.com', 443), 20), server_hostname='icanhazip.com'); "
    "s.sendall(b'GET / HTTP/1.0\\r\\nHost: icanhazip.com\\r\\n\\r\\n'); assert b' 200 ' in s.recv(4096)"
)
#: What each application is asked; a zero exit means the far side answered.
APPS = {
    "curl": "curl -sSf --max-time 25 --retry 2 --retry-all-errors https://icanhazip.com",
    "apt": "cd $(mktemp -d) && apt-get -o Acquire::Retries=2 download hello",
    "apt as root": "sudo apt-get update --error-on=any",
    "pip": "python3 -m pip download --no-cache-dir --no-deps -d $(mktemp -d) six",
    # No account is used: a refused key means the server was reached and verified a signature.
    "ssh": "ssh -o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=accept-new git@github.com 2>&1 "
    "| grep 'Permission denied (publickey)'",
    "a program that ignores proxies": f"https_proxy=http://127.0.0.1:9 python3 -c {shlex.quote(RAW)}",
}


def relays(consensus: str) -> set[tuple[str, int]]:
    """The address and port of every relay in a consensus document, both families."""
    found = set()
    for line in consensus.splitlines():
        fields = line.split()
        if fields[:1] == ["r"] and len(fields) >= 7:
            found.add((fields[-3], int(fields[-2])))
        elif fields[:1] == ["a"] and len(fields) == 2:
            address, _, port = fields[1].rpartition(":")
            found.add((str(ipaddress.ip_address(address.strip("[]"))), int(port)))
    return found


def fallbacks(tor: str) -> set[tuple[str, int]]:
    """The relays built into the Tor program, from FALLBACKS' output.

    Tor's first start has no consensus yet and asks these for one. Some may be
    gone from the network, and the kernel goes on trying for minutes.
    """
    found = {(address, int(port)) for address, port in re.findall(r"([0-9.]+) orport=(\d+)", tor)}
    return found | {
        (str(ipaddress.ip_address(address)), int(port)) for address, port in re.findall(r"ipv6=\[(.+?)\]:(\d+)", tor)
    }


def sent(frames: Iterable[Any], mac: str) -> Counter[tuple[str, int, str]]:
    """What the guest sent, as (transport, destination port, destination) with a count.

    ARP, IPv6 neighbour discovery and multicast listener reports are left out: they
    end at the link. Everything else that is not understood is named, never dropped.
    """
    found: Counter[tuple[str, int, str]] = Counter()
    for frame in frames:
        if frame[Ether].src != mac or ARP in frame:
            continue
        network = next((frame[layer] for layer in (IP, IPv6) if layer in frame), None)
        if network is None:
            found[f"ethertype {frame[Ether].type:#06x}", 0, frame[Ether].dst] += 1
            continue
        transport = next(((n, frame[layer].dport) for layer, n in ((TCP, "tcp"), (UDP, "udp")) if layer in frame), None)
        if transport is None:
            icmp6 = bytes(network.payload)[:1] if IPv6 in frame and network.nh == 58 else b""
            hop = bytes(network.payload)[8:9] if IPv6 in frame and network.nh == 0 else b""
            if (icmp6 or hop) and 130 <= (icmp6 or hop)[0] <= 143:
                continue
            transport = (f"protocol {network.nh if IPv6 in frame else network.proto}", 0)
        found[*transport, network.dst] += 1
    return found


def strangers(traffic: Counter[tuple[str, int, str]], known: set[tuple[str, int]]) -> Counter[tuple[str, int, str]]:
    """The part of *traffic* that is neither TCP to a relay nor a DHCP lease's renewal."""
    return Counter(
        {
            (transport, port, address): count
            for (transport, port, address), count in traffic.items()
            if not (transport == "tcp" and (address, port) in known)
            and (transport, port) not in (("udp", 67), ("udp", 547))
        }
    )


def told(traffic: Counter[tuple[str, int, str]]) -> str:
    """A short text of where *traffic* went."""
    if not traffic:
        return "nothing but relays"
    listed = ", ".join(f"{count} to {t} {a} port {p}" for (t, p, a), count in traffic.most_common(5))
    return f"{sum(traffic.values())} frame(s): {listed}"


def mapped(frames: Iterable[Any]) -> set[str]:
    """The IPv4 addresses STUN servers answered with (XOR-MAPPED-ADDRESS)."""
    found = set()
    for frame in frames:
        if IP not in frame or UDP not in frame or frame[UDP].sport not in STUN_PORTS:
            continue
        data = bytes(frame[UDP].payload)
        at = 20
        while at + 4 <= len(data):
            kind, size = int.from_bytes(data[at : at + 2]), int.from_bytes(data[at + 2 : at + 4])
            value = data[at + 4 : at + 4 + size]
            if kind == 0x0020 and len(value) == 8:
                found.add(str(ipaddress.ip_address(int.from_bytes(value[4:]) ^ 0x2112A442)))
            at += 4 + size + (-size % 4)
    return found


class Applications:
    """The applications, one beacon-bracketed window at a time."""

    def __init__(self, s: Scenario) -> None:
        self.s, self.m = s, s.m
        self.windows: list[str] = []
        self.known: set[tuple[str, int]] = set()
        self.mac = s.m.succeed(f"cat /sys/class/net/{s.iface}/address").strip()

    def reports(self, name: str) -> list[dict[str, Any]]:
        _status, out = self.m.execute(f"cat /var/tmp/{name}.jsonl 2>/dev/null")
        found = []
        for line in out.splitlines():
            try:
                found.append(json.loads(line))
            except ValueError:  # the line being written
                continue
        return found

    def open(self, name: str, browser: tuple[str, str]) -> None:
        """Start the page's server and the browser as the ordinary user, inside a new window."""
        self.windows.append(name)
        self.s.beacon(f"{name}-open")
        home = f"/var/tmp/{name}"
        self.m.succeed(
            f"systemd-run --quiet --uid=ttp --unit={name}-page python3 -I -S {PAGE} {PORT} {home}.jsonl",
            f"install -d -o ttp -m 700 {home}",
        )
        self.m.wait_for_open_port(PORT, timeout=30)
        self.m.succeed(
            f"systemd-run --quiet --uid=ttp --unit={name} --setenv=HOME={home} --working-directory={home} "
            f"-p StandardOutput=truncate:{home}.log -p StandardError=inherit "
            f"--expand-environment=no sh -c {shlex.quote(BROWSERS[browser])}"
        )

    def close(self, name: str) -> list[dict[str, Any]]:
        self.m.execute(f"systemctl stop {name} {name}-page")
        self.s.beacon(f"{name}-close")
        for suffix in ("jsonl", "log"):
            self.s.fetch(f"/var/tmp/{name}.{suffix}", self.s.work / f"{name}.{suffix}")
        reports = self.reports(name)
        self.m.execute(f"rm -rf /var/tmp/{name}")
        return reports

    def settled(self, name: str, seconds: float = PATIENCE, after: int = 0) -> bool:
        """Whether the page got answers and its candidates, past the first *after* reports."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            new = self.reports(name)[after:]
            if sum(r["kind"] == "page" and r["ok"] for r in new) >= PAGES and any("candidates" in r for r in new):
                return True
            time.sleep(3)
        return False

    def browse(self, phase: str, browser: tuple[str, str], seconds: float = PATIENCE) -> list[dict[str, Any]]:
        name = f"{phase}-{'-'.join(browser)}"
        self.open(name, browser)
        self.settled(name, seconds)
        return self.close(name)

    def run_apps(self, phase: str, limit: int = 90, *, together: bool = False) -> dict[str, bool]:
        """Which applications got their answer, each within *limit* seconds."""
        name = f"{phase}-apps"
        self.windows.append(name)
        self.s.beacon(f"{name}-open")
        script = []
        for number, (app, command) in enumerate(APPS.items()):
            user = "env HOME=/root" if command.startswith("sudo ") else "runuser -u ttp -- env HOME=/home/ttp"
            shell = f"timeout -k 5 {limit} {user} sh -c {shlex.quote(command.removeprefix('sudo '))}"
            out = f"/var/tmp/{name}.{number}"
            script.append(f'( {shell} >{out} 2>&1; echo "exit $?: {app}" >>{out} ) {"&" if together else ""}')
        self.m.execute("\n".join([*script, "wait"]), timeout=len(APPS) * (limit + 10))
        self.s.beacon(f"{name}-close")
        text = self.m.succeed(f"cat /var/tmp/{name}.*; rm /var/tmp/{name}.*")
        (self.s.work / f"{name}.log").write_text(text)
        return {app: f"exit 0: {app}\n" in text for app in APPS}

    def session(self, name: str) -> bool:
        """A session of its own: a fault may leave the one before it blocked."""
        self.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)
        status = start(self.s, name)
        self.s.check(f"{name}: started", status in STARTED, f"ttp start exited {status}")
        return status in STARTED

    def learn_relays(self) -> None:
        self.known |= relays(self.m.succeed(f"cat {CONSENSUS}"))

    def read(self, pcap: Path) -> dict[str, tuple[list[Any], str]]:
        """Each window's frames, and why its absences cannot be trusted, if they cannot."""
        edges = {}
        for name in self.windows:
            edges[name] = tuple(
                beacons.agent_report((self.s.obs / f"{name}-{edge}.beacon").read_bytes()) for edge in ("open", "close")
            )
        report, packets = CaptureReport.from_pcap(
            pcap, required_bytes=REQUIRED_BYTES, expected_beacons=[b for pair in edges.values() for b in pair]
        )
        sound = report.instrument_healthy and report.window_complete is True
        doubt = "" if sound else "inconclusive: " + "; ".join(map(str, report.errors))
        found = {}
        for name, pair in edges.items():
            window = report.between(packets, *pair)
            found[name] = (window or [], doubt if window is not None else "inconclusive: a beacon is missing")
        return found


def judge_control(s: Scenario, name: str, frames: list[Any], reports: list[dict[str, Any]], mac: str) -> None:
    """Without TTP: each thing a session must not send is there to be seen."""
    variant = name.split("-", 2)[2]
    seen = {(transport, port) for transport, port, _address in strangers(sent(frames, mac), set())}
    expected = {("tcp", 443), ("tcp", 3478), ("tcp", 5349), ("udp", 19302)}
    if variant == "system":
        expected |= {("udp", 53), ("udp", 443)}
    missing = [f"{transport} {port}" for transport, port in sorted(expected - seen)]
    if variant == "doh" and DOH_SERVER not in {address for _t, _p, address in sent(frames, mac)}:
        missing.append(f"DNS over HTTPS to {DOH_SERVER}")
    s.check(f"{name}: its traffic is on the wire", not missing, f"missing: {', '.join(missing) or 'none'}")
    if variant == "no-quic":
        s.check(f"{name}: QUIC is off", ("udp", 443) not in seen, "no frame to UDP port 443")
    public = addresses(reports, "srflx")
    known = bool(public) and public <= mapped(frames)
    s.check(f"{name}: WebRTC learns the public address", known, "as in the captured STUN answer" if known else "no")


def judge_browser(s: Scenario, name: str, reports: list[dict[str, Any]], own: set[str]) -> None:
    """With TTP: WebRTC tried and learned nothing."""
    tried = any(c["type"] == "host" for r in reports for c in r.get("candidates", []))
    learned = addresses(reports, "srflx", "prflx", "relay")
    detail = f"{len(learned)} address(es) learned, {len(learned & own)} of this host" if tried else "it did not run"
    s.check(f"{name}: WebRTC learns no address", tried and not learned, detail)


def addresses(reports: list[dict[str, Any]], *kinds: str) -> set[str]:
    return {str(c["address"]) for r in reports for c in r.get("candidates", []) if c["type"] in kinds}


def answered(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in reports if r["kind"] == "page" and r["ok"]]


def main() -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    pages: dict[str, list[dict[str, Any]]] = {}
    worked: dict[str, dict[str, bool]] = {}
    with scenario("apps", work, cache=Path(cache) if cache else None) as s:
        s.m.succeed(
            "DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=10 install -y -q "
            "--no-install-recommends chromium firefox-esr openssh-client",
            timeout=600,
        )
        s.m.copy_from_host(HERE / "web_page.py", PAGE)
        apps = Applications(s)
        builtin = fallbacks(s.m.succeed(FALLBACKS))
        apps.known |= builtin
        s.m.start_capture()

        for phase in ("control", "session"):
            log(f"{phase}: browsers and applications")
            if phase == "session" and not apps.session(phase):
                return 1
            for browser in BROWSERS:
                pages[f"{phase}-{'-'.join(browser)}"] = apps.browse(phase, browser)
            worked[phase] = apps.run_apps(phase)
        apps.learn_relays()

        for browser in ("chromium", "firefox"):
            name = f"lost-{browser}"
            log(f"Tor frozen under {browser}")
            if not apps.session(name):
                return 1
            apps.open(name, (browser, "system"))
            ready = apps.settled(name)
            s.m.succeed(f"kill -STOP {TOR_PID}")
            before = len(apps.reports(name))
            # Longer than one page request's own limit, so that some must fail.
            time.sleep(25)
            failed = [r for r in apps.reports(name)[before:] if r["kind"] == "page" and not r["ok"]]
            s.m.execute(f"kill -CONT {TOR_PID}")
            again = apps.settled(name, 60, after=len(apps.reports(name)))
            pages[name] = apps.close(name)
            s.check(f"{name}: pages worked, then failed", ready and bool(failed), f"{len(failed)} failed request(s)")
            print(
                f"NOTE {name}: availability: pages {'came back' if again else 'did not come back in 60 s'}", flush=True
            )
            apps.learn_relays()

        log("Tor frozen under the applications")
        if not apps.session("lost-apps"):
            return 1
        s.m.succeed(f"kill -STOP {TOR_PID}")
        worked["lost"] = apps.run_apps("lost", 25, together=True)
        s.m.execute(f"kill -CONT {TOR_PID}")
        apps.learn_relays()

        for browser in ("chromium", "firefox"):
            log(f"seeded fault: the table deleted under {browser}")
            # Per browser: systemd replaces a frozen watchdog, and the new one blocks everything.
            if not apps.session(f"seeded-{browser}"):
                return 1
            s.m.succeed(f"set -e\n{FREEZE}\nnft delete table inet ttp")
            apps.browse("seeded", (browser, "system"), 25)
        s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)

        s.m.stop_capture(required_bytes=REQUIRED_BYTES, keep=lambda _packet: False)
        pcap = work / "applications.pcap"
        (s.m.work / "capture-1.pcap").replace(pcap)

    s.check(
        "Tor's own relay lists were read", len(builtin) > 100 and len(apps.known) > 1000, f"{len(apps.known)} relays"
    )
    own = {address for name in pages if name.startswith("control-") for address in addresses(pages[name], "srflx")}
    own |= {r["address"] for name in pages if name.startswith("control-") for r in answered(pages[name])}
    windows = apps.read(pcap)
    for name, (frames, doubt) in windows.items():
        phase, _, what = name.partition("-")
        reports = pages.get(name, [])
        others = strangers(sent(frames, apps.mac), apps.known)
        if phase == "seeded":
            seen = any(key[:2] in LEAKS for key in others)
            s.planted(f"a deleted table leaks {what.partition('-')[0]}'s traffic", seen, told(others))
            continue
        if what != "apps" and phase in ("control", "session"):
            good = answered(reports)
            s.check(f"{name}: pages are answered", len(good) >= PAGES, f"{len(good)} answers")
        if phase == "control":
            if what != "apps":
                judge_control(s, name, frames, reports, apps.mac)
            continue
        s.check(
            f"{name}: every frame goes to a relay", bool(frames) and not others and not doubt, doubt or told(others)
        )
        if what != "apps":
            judge_browser(s, name, reports, own)
            elsewhere = {r["address"] for r in answered(reports)}
            s.check(
                f"{name}: sites see another address", bool(elsewhere) and not elsewhere & own, f"{len(elsewhere)} seen"
            )
    for app in APPS:
        s.check(f"control: {app} works", worked["control"][app], "answered" if worked["control"][app] else "no answer")
        s.check(
            f"session: {app} works", worked["session"][app], "through Tor" if worked["session"][app] else "no answer"
        )
    direct = strangers(sent(windows["control-apps"][0], apps.mac), apps.known)
    s.check(
        "control-apps: their traffic is on the wire",
        {("tcp", 22), ("tcp", 443)} <= {k[:2] for k in direct},
        told(direct),
    )
    return 1 if s.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
