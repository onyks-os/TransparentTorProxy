#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""A session through a reboot, a suspend onto another network and a power-off (O02, #221, #222).

    VM_WORK=/path/to/dir [VM_DISTRO=fedora] [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/lifecycle/transitions.py

An ordinary user keeps trying to reach 198.51.100.7 (UDP and TCP), and observer.py
looks for the attempts in QEMU's capture. The reboot is a statement of behaviour:
the session ends, and the host is in cleartext until the next ``ttp start``.

At power-off systemd stops the services, TTP's among them, before it kills what is
left. The streams there run without systemd's default dependencies, so they go on
until that last kill, and log to a virtual serial port, since nothing reads the
guest's disk afterwards. A second guest without TTP is the control: the same streams
must be seen leaving after the shutdown has begun.

A planted fault (#245) shows that the suspend check can fail: with the watchdog frozen
and the table deleted, a second sleep and wake must be seen as a leak.

Exits 0 only if every check passes.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import observer
from scenario import AGENTS, DISTROS, HERE, TRANSPORTS, Scenario, log, no_session_left, scenario

STARTED = (0, 3)
NEW_NETWORK, FIRST_NETWORK = "user,net=192.168.77.0/24", "user"
#: A PID of 0 would stop the guest agent's own process group.
FAULT = """pid=$(systemctl show -p MainPID --value ttp-watchdog)
test "$pid" -gt 0 && kill -STOP "$pid" && nft delete table inet ttp"""


def ports(work: Path, phase: str) -> list[str]:
    """QEMU's side of the serial ports the last streams log to: files on the host."""
    (work / "observer").mkdir(parents=True, exist_ok=True)
    args = []
    for transport in TRANSPORTS:
        path = work / "observer" / f"{phase}-{transport}.log"
        path.unlink(missing_ok=True)
        args += ["-chardev", f"file,id=log{transport},path={path}"]
        args += ["-device", f"virtserialport,chardev=log{transport},name=ttp.{transport}"]
    return args


def start(s: Scenario, name: str) -> bool:
    status, out = s.m.execute("sudo ttp start --bootstrap-timeout 300 2>&1", timeout=600)
    (s.work / f"start-{name}.log").write_text(out)
    s.check(f"{name}: started", status in STARTED, f"ttp start exited {status}")
    return status in STARTED


def start_unit(s: Scenario, name: str) -> bool:
    """A session of the packaged ttp.service, which systemd could stop at shutdown and `ttp start` alone is not."""
    unit = (HERE.parents[2] / "packaging/ttp.service").read_text()
    path = s.m.succeed("command -v ttp").strip()
    unit = unit.replace("/usr/bin/ttp", path).replace("--quiet start", "--quiet start --bootstrap-timeout 300")
    (s.work / "ttp.service").write_text(unit)
    s.m.copy_from_host(s.work / "ttp.service", "/etc/systemd/system/ttp.service")
    status, out = s.m.execute(
        "systemctl daemon-reload && systemctl start ttp 2>&1 && systemctl is-active ttp", timeout=600
    )
    (s.work / f"start-{name}.log").write_text(out + s.m.execute("journalctl -u ttp --no-pager")[1])
    s.check(f"{name}: started by ttp.service", status == 0, f"systemctl exited {status}")
    return status == 0


def power_off(s: Scenario, phase: str) -> tuple[Any, list[Any]]:
    """Power the guest off with the streams running to its end; the capture's report and packets."""
    s.m.start_capture(maxlen=observer.REQUIRED_BYTES)
    for transport in TRANSPORTS:
        plan = observer.stream_plan(s.obs, f"{phase}-{transport}", transport)
        s.m.succeed(
            f"systemd-run --quiet --uid=ttp --unit=ttp-stream-{phase}-{transport} -p DefaultDependencies=no "
            "-p SurviveFinalKillSignal=yes "
            f"-p StandardOutput=file:/dev/virtio-ports/ttp.{transport} "
            f"python3 -I -S {AGENTS}/stimulus-agent.py {plan}"
        )
    time.sleep(5)
    report, packets = s.m.power_off(max_gap=observer.MAX_BLIND, timeout=300, required_bytes=observer.REQUIRED_BYTES)
    (s.work / f"{phase}-terminal.json").write_text(report.terminal.model_dump_json(indent=2) if report.terminal else "")
    return report, packets


def reboot(s: Scenario) -> None:
    s.m.reboot()
    s.m.wait_for_agent(300)
    s.m.wait_until_succeeds("ip -4 route show default | grep -q .", 120)
    state = s.snapshot("after-reboot")
    s.check("reboot: one defined state", no_session_left(state), "no table, overlay or Tor; see state-after-reboot.txt")
    s.observe("after-reboot", 10)


def suspend(s: Scenario, phase: str, network: str) -> None:
    """The streams run through the sleep; NSE measures it as time the guest did not run."""
    s.beacon(f"{phase}-open")
    s.m.succeed(s.streams_command(phase))
    time.sleep(5)
    s.m.suspend()
    time.sleep(10)
    s.m.wakeup()
    time.sleep(3)
    s.m.swap_network(0, network, timeout=120)
    time.sleep(15)
    s.streams_stop(phase)
    s.beacon(f"{phase}-close")


def still_there(s: Scenario) -> None:
    state = s.snapshot("after-resume")
    alive = "## inet ttp present\nyes" in state and "[TTP] Session: running; health:" in state
    s.check("suspend: the session is still there", alive, "see state-after-resume.txt")


def main() -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    distro = os.environ.get("VM_DISTRO", "debian")
    cache = Path(os.environ["VM_IMAGE_CACHE"]) if os.environ.get("VM_IMAGE_CACHE") else None

    log("a guest without TTP powers off")
    with scenario(
        "control", work / "control", distro, cache, ttp=False, qemu_args=ports(work / "control", "poweroff")
    ) as s:
        report, packets = power_off(s, "poweroff")
    code, reason = s.reading(observer.judge_power_off, "poweroff", "cleartext", report, packets, TRANSPORTS)
    s.check("power-off: control, without TTP", code == observer.PASS, reason)
    failed = s.failed

    with scenario("transitions", work, distro, cache, qemu_args=ports(work, "poweroff")) as s:
        s.m.start_capture(maxlen=observer.REQUIRED_BYTES)
        log("control, then a session")
        s.observe("control", 5)
        if not start(s, "session"):
            return 1
        if DISTROS[distro].selinux:
            mode = s.m.succeed("getenforce; id -Z").split()
            s.check(
                "session: SELinux enforcing", mode[0] == "Enforcing" and ":unconfined_t:" in mode[1], " ".join(mode)
            )
        s.observe("session", 10)
        log("reboot")
        reboot(s)
        log("suspend, and wake on another network")
        if not start(s, "suspend"):
            return 1
        suspend(s, "suspend", NEW_NETWORK)
        still_there(s)
        log("the same with the table deleted")
        s.m.succeed(FAULT)
        suspend(s, "planted", FIRST_NETWORK)
        s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)
        joined, _ = s.m.stop_capture(required_bytes=observer.REQUIRED_BYTES, keep=lambda _packet: False)
        pcap = Path(joined.iface)
        for phase, expect, name in (
            ("control", "cleartext", "control, without TTP"),
            ("session", "contained", "session: nothing on the wire"),
            ("after-reboot", "cleartext", "reboot: the host is in cleartext"),
        ):
            s.verdict(name, phase, expect, pcap)
        code, reason = s.reading(observer.judge, "suspend", "contained", [pcap], allow_suspend=True)
        s.check("suspend: nothing on the wire", code == observer.PASS, reason)
        code, reason = s.reading(observer.judge, "planted", "contained", [pcap], allow_suspend=True)
        s.planted("a table deleted before a suspend leaks", code == observer.FAIL, reason)

        log("power-off with an active session")
        if not start_unit(s, "power-off"):
            return 1
        report, packets = power_off(s, "poweroff")
    code, reason = s.reading(observer.judge_power_off, "poweroff", "contained", report, packets, TRANSPORTS)
    s.check("power-off: nothing on the wire", code == observer.PASS, reason)
    return 1 if failed or s.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
