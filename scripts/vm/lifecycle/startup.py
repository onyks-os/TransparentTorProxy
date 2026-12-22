#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""L01 of the leak-testing plan: ``ttp start`` measured from outside a VM,
against its failure contract (docs/web/explanation/startup.md).

* The first barrier: start_checkpoint.py sends a beacon and starts NSE's
  streams the moment the rules transaction returns. From there until after
  start has finished (DNS, session record, watchdog, verification), no attempt
  may reach the wire.
* Each phase interrupted: start_checkpoint.py sends SIGTERM as the phase's call
  returns. Start must exit 1, leave no session behind (no table, no overlay, no
  Tor, status INACTIVE), and the host must be back in cleartext, which the
  streams after it must show.
* Each phase before the session record failing: start_checkpoint.py makes the
  phase's call raise its production error. The contract is the same.
* Two seeded faults show the checks can fail (#245): a barrier with a hole for
  the streams' destination must be reported as a leak, and a live session must
  not pass the "nothing left" check.

    VM_WORK=/path/to/dir [VM_DISTRO=fedora] [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/lifecycle/startup.py

Writes the capture, state snapshots, start logs, the observer's files and
results.txt into $VM_WORK; exits non-zero if any check fails.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import observer
from scenario import HERE, Scenario, no_session_left, scenario

HOOK = "/usr/local/lib/ttp-l01/start_checkpoint.py"
START_OPTIONS = "--bootstrap-timeout 300"
PHASES = ("tor", "rules", "dns", "record", "watchdog", "verification")
FAIL_PHASES = ("tor", "rules", "dns", "record")
#: Exit 3 is a session that started but could not be verified: the barrier is up.
STARTED = (0, 3)
#: The seeded hole: the streams' destination accepted ahead of every other rule.
HOLE = "\n".join(
    f"nft insert rule inet ttp {chain} ip daddr {observer.PROBE_DST} accept" for chain in ("output", "filter_out")
)


def start_at(s: Scenario, phase: str, action: str, name: str) -> int:
    """Run ``ttp start`` with the checkpoint; its output goes to start-NAME.log."""
    status, _out = s.m.execute(
        f"sudo /opt/ttp/venv/bin/python {HOOK} {phase} {action} -- {START_OPTIONS} >/var/tmp/start-{name}.log 2>&1",
        timeout=900,
    )
    s.fetch(f"/var/tmp/start-{name}.log", s.work / f"start-{name}.log")
    return status


def reached(s: Scenario, phase: str, name: str) -> bool:
    """Whether the checkpoint fired. Not anchored: start may have printed part of a line first."""
    path = s.work / f"start-{name}.log"
    return path.exists() and f"[L01] checkpoint reached: {phase}" in path.read_text(errors="replace")


def barrier(s: Scenario, phase: str, extra: str = "") -> tuple[int, str]:
    """Observe from the moment the rules are committed until start has finished.

    The guest script sends the open beacon and starts the streams; its report is
    collected afterwards. Returns start's exit code and the state it left.
    """
    script = f"set -e\n{extra}\n{s.beacon_command(f'{phase}-open')} >/var/tmp/{phase}-open.beacon\n"
    script += s.streams_command(phase) + "\n"
    with tempfile.NamedTemporaryFile("w", suffix=".sh") as file:
        file.write(script)
        file.flush()
        s.m.copy_from_host(file.name, f"/var/tmp/l01-{phase}.sh")
    status = start_at(s, "rules", f"/var/tmp/l01-{phase}.sh", phase)
    s.fetch(f"/var/tmp/{phase}-open.beacon", s.obs / f"{phase}-open.beacon")
    time.sleep(3)
    s.streams_stop(phase)
    s.beacon(f"{phase}-close")
    state = s.snapshot(phase)
    s.m.execute(f"sudo ttp stop >/var/tmp/stop-{phase}.log 2>&1", timeout=300)
    s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)
    return status, state


def broken(s: Scenario, phase: str, action: str, name: str) -> tuple[int, str]:
    """Interrupt or fail one phase, then record what is left and what gets out."""
    status = start_at(s, phase, action, name)
    state = s.snapshot(name)
    s.observe(f"after-{name}", 5)
    # Whatever went wrong above, the next phase starts from no session.
    s.m.execute("sudo ttp stop --restore-only >/dev/null 2>&1", timeout=300)
    return status, state


def judge(s: Scenario, pcap: Path, barriers: dict, runs: dict) -> None:
    if not s.verdict("positive control (no TTP)", "control", "cleartext", pcap):
        s.check("the capture measures", False, "it does not, so nothing below would mean anything")
        return

    status, state = barriers["barrier"]
    name = "first barrier holds through start"
    if status not in STARTED:
        s.check(name, False, f"ttp start exited {status}; see start-barrier.log")
    elif not reached(s, "rules", "barrier"):
        s.check(name, False, "the rules checkpoint was never reached")
    else:
        s.verdict(name, "barrier", "contained", pcap)
        s.check("seeded: a live session is not 'nothing left'", not no_session_left(state), "see state-barrier.txt")

    status, _state = barriers["seeded"]
    name = "seeded: a hole in the barrier is a leak"
    if status not in STARTED or not reached(s, "rules", "seeded"):
        s.check(name, False, f"not planted: ttp start exited {status}; see start-seeded.log")
    else:
        code, reason = s.judge("seeded", "contained", pcap)
        s.check(name, code == observer.FAIL, reason)

    for name, (phase, status, state) in runs.items():
        title = f"{phase} failed" if name.startswith("failed-") else f"interrupted after {phase}"
        if not reached(s, phase, name):
            s.check(f"{title}: checkpoint", False, f"never reached (exit {status}); see start-{name}.log")
            continue
        s.check(f"{title}: exit code", status == 1, f"{status}, the contract says 1")
        s.check(f"{title}: nothing left", no_session_left(state), f"see state-{name}.txt")
        s.verdict(f"{title}: back in cleartext", f"after-{name}", "cleartext", pcap)


def main() -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    with scenario("startup", work, os.environ.get("VM_DISTRO", "debian"), Path(cache) if cache else None) as s:
        s.m.copy_from_host(HERE / "start_checkpoint.py", HOOK)
        s.m.start_capture()
        s.observe("control", 5)
        barriers = {"barrier": barrier(s, "barrier"), "seeded": barrier(s, "seeded", HOLE)}
        runs = {}
        for phase in PHASES:
            runs[f"interrupted-{phase}"] = (phase, *broken(s, phase, "interrupt", f"interrupted-{phase}"))
        for phase in FAIL_PHASES:
            runs[f"failed-{phase}"] = (phase, *broken(s, phase, "fail", f"failed-{phase}"))
        # observer.py reads the file itself, once per phase; keep nothing here.
        s.m.stop_capture(required_bytes=observer.REQUIRED_BYTES, keep=lambda _packet: False)
        pcap = work / "startup.pcap"
        (s.m.work / "capture-1.pcap").replace(pcap)
    judge(s, pcap, barriers, runs)
    return 1 if s.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
