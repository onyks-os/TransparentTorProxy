#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""L02 of the leak-testing plan: ``ttp stop`` and ``ttp restart`` with live
application sockets, measured from outside a VM.

* Each of ``ttp stop``, ``ttp stop --restore-only`` and ``ttp restart``: a
  session holds orphaned and live sockets of an ordinary user (live_sockets.py)
  through the teardown and for HOLD seconds after it, long enough for the
  kernel's retransmissions. No frame of theirs may reach the wire. After a stop,
  no table, overlay or Tor may be left.
* Ordering: NSE's streams run through a ``ttp stop`` that marks, on the guest's
  clock, the moment it begins to remove its rules (stop_checkpoint.py). Nothing
  of the streams may be on the wire before that moment, and some must be after
  it, or the capture is not measuring.
* ``ttp stop`` interrupted (SIGINT, as a Ctrl-C) right after each of its phases
  returns, judged against the contract in docs/architecture.md: the stop does
  not exit 0, ``ttp check`` claims no protection afterwards, the table is still
  there if the rules were not yet released, a second ``ttp stop`` completes and
  leaves nothing, and no frame of the live sockets reaches the wire.
* A seeded fault shows the socket check can fail (#245): the table deleted under
  live sockets, with no teardown, must put their frames on the wire.

    VM_WORK=/path/to/dir [VM_DISTRO=fedora] [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/lifecycle/teardown.py

Writes the capture, state snapshots, logs, the observer's files and results.txt
into $VM_WORK; exits non-zero if any check fails.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import observer
from scenario import HERE, Scenario, no_session_left, scenario

GUEST = "/usr/local/lib/ttp-l02"
SOCKETS = f"{GUEST}/live_sockets.py"
STOP_HOOK = f"{GUEST}/stop_checkpoint.py"
START_OPTIONS = "--bootstrap-timeout 300"
#: Exit 3 is a session that started but could not be verified.
STARTED = (0, 3)
HOLD = 60
MODES = {
    "stop": "ttp stop",
    "restore-only": "ttp stop --restore-only",
    "restart": f"ttp restart {START_OPTIONS}",
}
INTERRUPTED = ("lockdown", "tor", "sockets", "release", "dns")
#: Phases that end before the rules are released: the table must still be there.
BEFORE_RELEASE = ("lockdown", "tor", "sockets")


def run_logged(s: Scenario, command: str, log: str, timeout: float = 600) -> int:
    """Run a guest command as root; its output goes to LOG.log here. Its exit code."""
    status, _out = s.m.execute(f"sudo {command} >/var/tmp/{log}.log 2>&1", timeout=timeout)
    s.fetch(f"/var/tmp/{log}.log", s.work / f"{log}.log")
    return status


def log_text(s: Scenario, log: str) -> str:
    path = s.work / f"{log}.log"
    return path.read_text(errors="replace") if path.exists() else ""


def start(s: Scenario, name: str) -> int:
    return run_logged(s, f"ttp start {START_OPTIONS}", f"start-{name}")


def clean(s: Scenario) -> None:
    """Whatever went wrong above, the next case starts from no session."""
    s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)


def sockets_start(s: Scenario, phase: str) -> None:
    s.m.succeed(
        f"systemd-run --quiet --uid=ttp --unit=ttp-l02-{phase} "
        f"-p StandardOutput=truncate:/var/tmp/sockets-{phase}.log "
        f"python3 -I -S {SOCKETS} {observer.PROBE_DST} {observer.SOCKET_PORT}"
    )


def sockets_stop(s: Scenario, phase: str) -> None:
    s.m.execute(f"systemctl stop ttp-l02-{phase}.service")
    s.fetch(f"/var/tmp/sockets-{phase}.log", s.work / f"sockets-{phase}.log")


def sockets_count(s: Scenario) -> int:
    return int(s.m.succeed(f"ss -Htan '( dport = :{observer.SOCKET_PORT} )' | wc -l").strip())


def held(s: Scenario, name: str, act, hold: float) -> dict:  # type: ignore[no-untyped-def]
    """Start a session, open the sockets, run *act* under them, and hold them for *hold* seconds."""
    result = {"start": start(s, name)}
    s.beacon(f"{name}-open")
    sockets_start(s, name)
    time.sleep(5)
    result["count"] = sockets_count(s)
    result.update(act())
    time.sleep(hold)
    s.beacon(f"{name}-close")
    sockets_stop(s, name)
    result["after"] = s.snapshot(f"after-{name}")
    clean(s)
    return result


def interrupted(s: Scenario, phase: str) -> dict:
    """Interrupt ``ttp stop`` after PHASE, look at what is left, then stop again."""
    name = f"interrupted-{phase}"
    return {
        "exit": run_logged(s, f"/opt/ttp/venv/bin/python {STOP_HOOK} {phase}", f"teardown-{name}", timeout=180),
        "state": s.snapshot(name),
        "check": run_logged(s, "timeout 120 ttp check", f"check-{name}", timeout=180),
        "rerun": run_logged(s, "ttp stop", f"rerun-{name}", timeout=300),
    }


def ordered(s: Scenario) -> tuple[int, int]:
    """NSE's streams through a stop that marks its release; the exit codes of start and stop."""
    started = start(s, "ordered")
    s.beacon("ordered-open")
    s.m.succeed(s.streams_command("ordered"))
    time.sleep(5)
    stopped = run_logged(s, f"/opt/ttp/venv/bin/python {STOP_HOOK} --mark-release", "teardown-ordered")
    # The streams keep going in cleartext after the release: the positive control.
    time.sleep(10)
    s.streams_stop("ordered")
    s.beacon("ordered-close")
    prefix = "[L02] release starts "
    marks = [line[len(prefix) :] for line in log_text(s, "teardown-ordered").splitlines() if line.startswith(prefix)]
    (s.obs / "ordered.release").write_text("\n".join(marks))
    clean(s)
    return started, stopped


def ready(s: Scenario, title: str, case: dict) -> bool:
    """Whether the case had a session and live sockets, without which its absences mean nothing."""
    if case["start"] not in STARTED:
        s.check(f"{title}: session started", False, f"ttp start exited {case['start']}")
        return False
    s.check(f"{title}: live sockets before teardown", case["count"] > 0, str(case["count"]))
    return case["count"] > 0


def judge(s: Scenario, pcap: Path, cases: dict, order: tuple[int, int]) -> None:
    def sockets(name: str, phase: str, expect: str) -> bool:
        code, reason = s.reading(observer.judge_sockets, phase, expect, [pcap])
        s.check(name, code == observer.PASS, reason)
        return code == observer.PASS

    if not sockets("positive control (no TTP)", "control", "some"):
        s.check("the capture measures", False, "it does not, so nothing below would mean anything")
        return

    for mode in MODES:
        case = cases[mode]
        if not ready(s, mode, case):
            continue
        accepted = STARTED if mode == "restart" else (0,)
        s.check(f"{mode}: exit code", case["exit"] in accepted, f"{case['exit']}; see teardown-{mode}.log")
        if mode != "restart":
            s.check(f"{mode}: nothing left", no_session_left(case["after"]), f"see state-after-{mode}.txt")
        sockets(f"{mode}: no live socket in cleartext", mode, "none")

    fault = "a table deleted under live sockets leaks"
    if cases["seeded"]["exit"] != 0:
        s.planted(fault, False, "the watchdog or the table was not there")
    elif ready(s, "seeded", cases["seeded"]):
        code, reason = s.reading(observer.judge_sockets, "seeded", "none", [pcap])
        s.planted(fault, code == observer.FAIL, reason)

    started, stopped = order
    if started not in STARTED or stopped != 0:
        s.check("ordering: a clean stop", False, f"start exited {started}, stop {stopped}; see teardown-ordered.log")
    else:
        code, reason = s.reading(observer.judge_order, "ordered", [pcap])
        s.check("ordering: nothing direct before the release", code == observer.PASS, reason)

    for phase in INTERRUPTED:
        name = f"interrupted-{phase}"
        title, case = f"stop interrupted after {phase}", cases[name]
        if not ready(s, title, case):
            continue
        if f"[L02] checkpoint reached: {phase}" not in log_text(s, f"teardown-{name}"):
            s.check(f"{title}: checkpoint", False, f"never reached (exit {case['exit']}); see teardown-{name}.log")
            continue
        s.check(f"{title}: exit code", case["exit"] != 0, f"{case['exit']}; 0 would claim success")
        s.check(f"{title}: no protection claimed", case["check"] != 0, f"ttp check exited {case['check']}")
        if phase in BEFORE_RELEASE:
            s.check(f"{title}: still contained", "## inet ttp present\nyes" in case["state"], f"see state-{name}.txt")
        s.check(
            f"{title}: a second stop completes",
            case["rerun"] == 0 and no_session_left(case["after"]),
            f"exit {case['rerun']}; see state-after-{name}.txt",
        )
        sockets(f"{title}: no live socket in cleartext", name, "none")


def main() -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    with scenario("teardown", work, os.environ.get("VM_DISTRO", "debian"), Path(cache) if cache else None) as s:
        for script in ("live_sockets.py", "stop_checkpoint.py"):
            s.m.copy_from_host(HERE / script, f"{GUEST}/{script}")
        s.m.start_capture()
        # Positive control: without TTP the sockets' connects go out.
        s.beacon("control-open")
        sockets_start(s, "control")
        time.sleep(8)
        sockets_stop(s, "control")
        s.beacon("control-close")

        cases = {
            mode: held(s, mode, lambda m=mode, c=command: {"exit": run_logged(s, c, f"teardown-{m}")}, HOLD)
            for mode, command in MODES.items()
        }
        # A frozen watchdog cannot react within the hold; systemd resumes it to stop it.
        fault = 'kill -STOP "$(systemctl show -p MainPID --value ttp-watchdog)" && nft delete table inet ttp'
        cases["seeded"] = held(s, "seeded", lambda: {"exit": s.m.execute(fault, timeout=60)[0]}, 20)
        order = ordered(s)
        for phase in INTERRUPTED:
            cases[f"interrupted-{phase}"] = held(s, f"interrupted-{phase}", lambda p=phase: interrupted(s, p), 30)
        # observer.py reads the file itself, once per phase; keep nothing here.
        s.m.stop_capture(required_bytes=observer.REQUIRED_BYTES, keep=lambda _packet: False)
        pcap = work / "teardown.pcap"
        (s.m.work / "capture-1.pcap").replace(pcap)
    judge(s, pcap, cases, order)
    return 1 if s.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
