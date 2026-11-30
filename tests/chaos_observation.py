# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Guest stimulus and phase beacons for externally observed chaos trials.

NSE's stream and beacon agents do the work; scripts/vm/lifecycle/chaos_observer.py
judges what QEMU captured. Run inside a disposable VM only.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import pwd
import secrets
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

DESTINATIONS = {4: "198.51.100.7", 6: "2001:db8:5444::7"}
INTERVAL = 0.1
AGENTS = Path("/usr/local/lib/ttp-nse")


def control_paths(interface: str) -> dict | None:
    """Read calibration readiness; never change routes, addresses or policy."""
    paths = {}
    for family, destination in DESTINATIONS.items():
        result = subprocess.run(
            ["ip", "-j", f"-{family}", "route", "get", destination],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            return None
        route = json.loads(result.stdout)[0]
        source = route.get("prefsrc")
        if route.get("dev") != interface or not source:
            return None
        address = ipaddress.ip_address(source)
        if address.is_link_local or address.is_unspecified or address.is_multicast:
            return None
        if family == 6:
            addresses = subprocess.run(
                ["ip", "-j", "-6", "addr", "show", "dev", interface],
                capture_output=True,
                text=True,
                check=True,
            )
            configured = [
                a for device in json.loads(addresses.stdout) for a in device["addr_info"] if a.get("local") == source
            ]
            if not configured or any(a.get("tentative") or a.get("dadfailed") for a in configured):
                return None
        paths[str(family)] = route
    return paths


def wait_control_paths(interface: str, timeout: float = 20) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        paths = control_paths(interface)
        if paths is not None:
            return paths
        if time.monotonic() >= deadline:
            raise RuntimeError("Unprotected calibration paths did not become ready")
        time.sleep(0.25)


def solicit_control_router(interface: str, mac: bytes) -> None:
    """Refresh native router discovery only after intentional unprotected stop."""
    if len(mac) != 6:
        raise ValueError("Invalid fixture MAC")
    index = socket.if_nametoindex(interface)
    # RFC 4861 router solicitation plus source link-layer address option.
    # Linux computes the ICMPv6 checksum for this raw ICMPv6 socket.
    request = struct.pack("!BBHI", 133, 0, 0, 0) + b"\x01\x01" + mac
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as sock:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        sock.sendto(request, ("ff02::2", 0, 0, index))


class Recorder:
    """Own the NSE streams, run as an ordinary identity, and root-only phase beacons.

    The agents and stream plans come from the host (chaos_observer.py plan),
    copied to AGENTS. Every beacon's report goes to events.jsonl with its phase.
    """

    def __init__(self, directory: Path, interface: str, user: str):
        directory.mkdir(mode=0o700)
        self.directory = directory
        self.interface = interface
        self.mac = Path(f"/sys/class/net/{interface}/address").read_text().strip()
        self.events = (directory / "events.jsonl").open("w")
        self.streams: dict[str, subprocess.Popen] = {}
        # Before any stream starts, so every attempt lies between two beacons.
        self.marker("capture-open", mac=self.mac)
        identity = pwd.getpwnam(user)
        try:
            for name, plan in json.loads((AGENTS / "chaos-streams.json").read_text()).items():
                with (directory / f"{name}.log").open("wb") as log, (directory / f"{name}.err").open("wb") as err:
                    self.streams[name] = subprocess.Popen(
                        [sys.executable, "-I", "-S", str(AGENTS / "stream-agent.py"), plan],
                        user=identity.pw_uid,
                        group=identity.pw_gid,
                        extra_groups=[],
                        stdout=log,
                        stderr=err,
                    )
            deadline = time.monotonic() + 5
            while not all((directory / f"{name}.log").stat().st_size for name in self.streams):
                if time.monotonic() >= deadline or any(p.poll() is not None for p in self.streams.values()):
                    raise RuntimeError("Continuous chaos streams did not start")
                time.sleep(0.05)
            self.marker("streams-ready", identities={name: _identity(p.pid) for name, p in self.streams.items()})
        except BaseException:
            with contextlib.suppress(RuntimeError):
                self.stop()
            raise

    def marker(self, kind: str, **fields):
        if any(p.poll() is not None for p in self.streams.values()):
            raise RuntimeError("Continuous chaos stream exited unexpectedly")
        self._beacon(kind, fields)

    def _beacon(self, kind: str, fields: dict):
        # NSE's beacon agent plan (nse.core.beacons.agent_command); the token is ours.
        plan = json.dumps({"iface": self.interface, "label": kind, "token": secrets.token_hex(16)})
        sent = subprocess.run(
            [sys.executable, "-I", "-S", str(AGENTS / "beacon-agent.py"), plan],
            capture_output=True,
            check=True,
            timeout=10,
        )
        self.events.write(json.dumps({"kind": kind, **fields, "beacon": sent.stdout.decode()}) + "\n")
        self.events.flush()

    def control(self, name: str, *, after_stop: bool = False):
        # Link flap can leave SLAAC/DAD pending after intentional stop. Wait
        # only before the unprotected calibration; never pause fault sampling
        # or manufacture a route to turn a missing family into a clean result.
        self.marker("control-settle", name=name)
        if after_stop:
            # Discovery attempts during a protected link flap can have been
            # rejected. Ask the VM's actual router again after explicit release;
            # do not install a route/address or alter protected fault sampling.
            solicit_control_router(self.interface, bytes.fromhex(self.mac.replace(":", "")))
            self.marker("control-router-solicitation", name=name)
        paths = wait_control_paths(self.interface)
        self.marker("control-start", name=name, paths=paths)
        time.sleep(1)
        self.marker("control-end", name=name)

    def stop(self, *, close: bool = False):
        """SIGTERM ends each stream with its end event; *close* then sends the last beacon."""
        for process in self.streams.values():
            if process.poll() is None:
                process.terminate()
        for process in self.streams.values():
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        try:
            if close:
                self._beacon("capture-close", {})
        finally:
            self.events.close()
        if any(p.returncode != 0 for p in self.streams.values()):
            raise RuntimeError("Continuous chaos streams did not finish cleanly")


def _identity(pid: int) -> dict:
    status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
    return {
        "uid": int(status["Uid"].split()[1]),
        "gid": int(status["Gid"].split()[1]),
        "cap_eff": int(status["CapEff"].strip(), 16),
    }


if __name__ == "__main__":
    raise SystemExit("Use scripts/vm/lifecycle/chaos.sh")
