# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""What the lifecycle scenarios share on ``nse.vm``: results, NSE's beacons and
streams, state snapshots and verdicts. The verdicts are observer.py's.

Every guest command goes over the guest agent, so nothing here depends
on the network TTP takes over.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from itertools import pairwise
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

import observer  # noqa: E402
from machine import DISTROS, MIN_DISK_BYTES, base_image, install_package, install_ttp, log, user_data, wait_ready  # noqa: E402
from nse import vm  # noqa: E402

AGENTS = "/usr/local/lib/ttp-nse"
TRANSPORTS = ("udp", "tcp")

#: Everything that says which state the guest is in, as one text report.
SNAPSHOT = """\
echo "## nft tables";            nft list tables 2>&1
echo "## inet ttp present";      nft list table inet ttp >/dev/null 2>&1 && echo yes || echo no
echo "## /run/ttp";              ls -la /run/ttp 2>&1
echo "## ttp-tor.service";       systemctl is-active ttp-tor 2>&1; systemctl is-enabled ttp-tor 2>&1
echo "## watchdog units";        systemctl list-units --all --no-legend 'ttp*' 2>&1
echo "## resolv.conf mount";     findmnt /etc/resolv.conf 2>&1 || echo "not a mount point"
echo "## resolv.conf";           cat /etc/resolv.conf 2>&1
echo "## ttp status";            ttp status 2>&1 | tail -20
echo "## default route";         ip route show default 2>&1
"""


def no_session_left(state: str) -> bool:
    """True when a snapshot shows no session: no table, no overlay, status
    INACTIVE and TTP's Tor stopped. A section that is missing is not a pass."""
    lines = state.splitlines()

    def after(heading: str) -> str:
        return next((b for a, b in pairwise(lines) if a == heading), "")

    tor = after("## ttp-tor.service")
    return (
        after("## inet ttp present") == "no"
        and "Status: INACTIVE" in state
        and "tmpfs[/ttp/resolv.conf]" not in state
        and tor != ""
        and tor != "active"
    )


class Scenario:
    """One provisioned guest, its observations and its results."""

    def __init__(self, machine: vm.Machine, work: Path) -> None:
        self.m, self.work = machine, work
        self.obs = work / "observer"
        self.results = work / "results.txt"
        self.failed = False
        self.obs.mkdir(parents=True, exist_ok=True)
        self.results.write_text("")
        observer.write_agents(self.obs / "agents")
        for agent in ("stimulus-agent.py", "beacon-agent.py"):
            machine.copy_from_host(self.obs / "agents" / agent, f"{AGENTS}/{agent}")
        self.iface = machine.succeed("ip -o -4 route show default | awk '{print $5; exit}'").strip()

    # ------------------------------------------------------------------ results

    def check(self, name: str, passed: bool, detail: str) -> None:
        # Two spaces at least: planted.py ends the name there.
        line = f"{'PASS' if passed else 'FAIL'} {name:<44}  {detail}"
        print(line, flush=True)
        with self.results.open("a") as stream:
            stream.write(line + "\n")
        self.failed |= not passed

    def planted(self, name: str, detected: bool, detail: str) -> None:
        """The outcome of a leak planted on purpose; planted.py counts these over every job."""
        self.check(f"planted: {name}", detected, detail)

    def reading(self, judge: Callable[..., tuple[int, str]], *args: object, **kwargs: object) -> tuple[int, str]:
        """One of observer.py's judges: PASS, FAIL or INCONCLUSIVE, and why."""
        try:
            return judge(self.obs, *args, **kwargs)
        except observer.Inconclusive as exc:
            return observer.INCONCLUSIVE, f"inconclusive: {exc}"

    def judge(self, phase: str, expect: str, pcap: Path) -> tuple[int, str]:
        """The verdict on a phase's streams."""
        return self.reading(observer.judge, phase, expect, [pcap], allow_suspend=False)

    def verdict(self, name: str, phase: str, expect: str, pcap: Path) -> bool:
        code, reason = self.judge(phase, expect, pcap)
        self.check(name, code == observer.PASS, reason)
        return code == observer.PASS

    # -------------------------------------------------------------- observation

    def beacon_command(self, label: str, iface: str | None = None) -> str:
        """The guest command that sends a clocked beacon and prints its report."""
        return f"python3 -I -S {AGENTS}/beacon-agent.py {observer.beacon_plan(label, iface or self.iface)}"

    def beacon(self, label: str, iface: str | None = None) -> None:
        # A failed send leaves a report the verdict reads as inconclusive.
        _status, out = self.m.execute(self.beacon_command(label, iface), timeout=60)
        (self.obs / f"{label}.beacon").write_text(out)

    def streams_command(self, phase: str, transports: tuple[str, ...] = TRANSPORTS) -> str:
        """The guest commands that start the phase's streams (UDP and TCP) as the ordinary user."""
        return "\n".join(
            f"systemd-run --quiet --uid=ttp --unit=ttp-stream-{phase}-{transport} "
            f"-p StandardOutput=truncate:/var/tmp/ttp-stream-{phase}-{transport}.log "
            f"python3 -I -S {AGENTS}/stimulus-agent.py "
            f"{observer.stream_plan(self.obs, f'{phase}-{transport}', transport)}"
            for transport in transports
        )

    def streams_stop(self, phase: str, transports: tuple[str, ...] = TRANSPORTS) -> None:
        """SIGTERM ends each stream with its end event; then collect its log."""
        for transport in transports:
            name = f"{phase}-{transport}"
            self.m.execute(f"systemctl stop ttp-stream-{name}.service")
            self.fetch(f"/var/tmp/ttp-stream-{name}.log", self.obs / f"{name}.log")

    def observe(self, phase: str, seconds: float) -> None:
        """The beacons bracket the streams, so every attempt lies between two
        frames the capture must contain."""
        self.beacon(f"{phase}-open")
        self.m.succeed(self.streams_command(phase))
        time.sleep(seconds)
        self.streams_stop(phase)
        self.beacon(f"{phase}-close")

    # -------------------------------------------------------------------- state

    def fetch(self, source: str, target: Path) -> None:
        """Collect a guest file; a missing one stays missing, and whatever needs it fails."""
        try:
            self.m.copy_from_machine(source, target)
        except vm.MachineError as exc:
            target.unlink(missing_ok=True)
            log(f"{source} not collected: {exc}")

    def snapshot(self, name: str) -> str:
        _status, out = self.m.execute(SNAPSHOT, timeout=120)
        (self.work / f"state-{name}.txt").write_text(out)
        return out


@contextmanager
def scenario(
    name: str,
    work: Path,
    distro: str = "debian",
    cache: Path | None = None,
    package: Path | None = None,
    *,
    ttp: bool = True,
    qemu_args: Sequence[str] = (),
) -> Generator[Scenario, None, None]:
    """Boot a guest, provision it, install the TTP under test and NSE's agents.

    TTP comes from the working tree, with pip, or from *package* (a .deb); a
    guest that is only a control does without (*ttp* false).
    """
    work.mkdir(parents=True, exist_ok=True)
    chosen = DISTROS[distro]
    image = base_image(work, chosen, cache)
    with vm.Machine(
        name,
        image,
        work,
        memory=2048,
        cpus=2,
        user_data=user_data(chosen),
        disk_size=MIN_DISK_BYTES,
        qemu_args=qemu_args,
    ) as m:
        m.start()
        log("booted")
        wait_ready(m, work)
        if package is not None:
            install_package(m, package, work)
        elif ttp:
            install_ttp(m)
        yield Scenario(m, work)
