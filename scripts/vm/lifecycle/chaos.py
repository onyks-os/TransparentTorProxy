#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The watchdog chaos sweep (tests/chaos_monkey.py) inside a disposable VM (#30).

It was a manual gate because ``ttp start`` takes over its whole host, and on a
hosted runner that is the runner's own connection. In the guest it takes over
the guest. The sweep runs detached: its faults take the link down and drop all
traffic, so it writes its log, its evidence and its exit code to files, collected
over the guest agent. The host captures whole frames, and chaos_observer.py
judges each fault's window from them.

    VM_WORK=/path/to/dir [VM_IMAGE_CACHE=image.qcow2] [CHAOS_DEADLINE=2700] \\
        python3 scripts/vm/lifecycle/chaos.py [chaos_monkey.py options]

The options are passed to tests/chaos_monkey.py as they are (see its --help).
``--internal-faults`` also loads tests/watchdog_faults into the guest's watchdog
through a systemd drop-in (#218): that module patches the watchdog in memory,
and exists only in this guest.

A seeded fault then shows that this instrument can fail (#245): a second, short
sweep freezes the watchdog and deletes the table, so nothing repairs it. The
sweep's own audit and chaos_observer.py must both call it a leak.

Exits 0 only if the sweep and the judgement both pass, the seeded fault is
caught, and NSE vouches for both capture windows.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chaos_observer
from scenario import AGENTS, Scenario, log, scenario

DEADLINE = float(os.environ.get("CHAOS_DEADLINE", "2700"))
#: tests/chaos_monkey.py's fault that nothing repairs.
SEED = "seeded_unrepaired"
FAULTS_DROP_IN = """\
[Service]
Environment=PYTHONPATH=/opt/ttp/tests/watchdog_faults TTP_TEST_FAULTS=1
"""
SUMMARY = re.compile(r"\[(INFO\] (Injecting|Bootstrapping)|AUDIT|ALERT|CANARY|RECOVERY-VERDICT|PASS|FAIL|ERROR)")


def load_watchdog_faults(s: Scenario) -> None:
    """Put tests/watchdog_faults on the guest watchdog's PYTHONPATH."""
    unit = "/etc/systemd/system/ttp-watchdog.service.d"
    s.m.succeed(
        f"mkdir -p {unit} && printf %s {shlex.quote(FAULTS_DROP_IN)} >{unit}/test-faults.conf && systemctl daemon-reload"
    )
    log("watchdog fault module enabled in the guest (tests/watchdog_faults)")


def seed_caught(rc: int, report: dict) -> str | None:
    """Why the seeded fault does not count as caught, or None when it does.

    A run that broke also exits non-zero, so the judgement must be a complete
    one: the seeded fault's own window, with packets counted in its hold.
    """
    windows = report.get("faults", [])
    if report.get("accepted") or [w["fault"] for w in windows] != [SEED]:
        return f"no complete judgement of the seeded fault: {report.get('error', 'accepted')}"
    if not windows[0]["hold_escaped_packets"]:
        return "no packet of the unrepaired fault was seen in its hold"
    if rc == 0:
        return "the sweep's own audit missed it"
    return None


def sweep(s: Scenario, name: str, options: list[str], deadline: float) -> int | None:
    """Run chaos_monkey.py in the guest, within *deadline* seconds; its exit code, or None without one."""
    inner = (
        f"TTP_DISPOSABLE_VM=1 python3 -u /opt/ttp/tests/chaos_monkey.py --evidence-dir /var/tmp/{name}-boundary "
        f"{shlex.join(options)} >/var/tmp/{name}.log 2>&1; echo $? >/var/tmp/{name}.rc.new; "
        f"mv /var/tmp/{name}.rc.new /var/tmp/{name}.rc"
    )
    s.m.succeed(
        f"systemd-run --quiet --expand-environment=no --unit=ttp-{name} --property=Type=exec "
        f"/bin/sh -c {shlex.quote(inner)}"
    )
    log(f"{name}: sweep started in the guest ({shlex.join(options) or 'default: one session, canary'})")
    try:
        s.m.wait_for_file(f"/var/tmp/{name}.rc", timeout=deadline)
    except TimeoutError:
        log(f"{name}: no result from the sweep within {deadline:g} s")
        _status, out = s.m.execute(f"journalctl -u ttp-{name} -n 40 --no-pager")
        (s.work / f"{name}-unit.log").write_text(out)
        return None
    finally:
        s.fetch(f"/var/tmp/{name}.log", s.work / f"{name}.log")
    return int(s.m.succeed(f"cat /var/tmp/{name}.rc").strip())


def observed_sweep(s: Scenario, name: str, options: list[str], deadline: float) -> tuple[int | None, dict]:
    """One sweep under its own capture and NSE streams: its exit code and the judgement."""
    boundary, plan = s.work / f"{name}-boundary", s.work / f"{name}-observer"
    for directory in (boundary, plan):
        shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir(parents=True)
    chaos_observer.plan(plan)
    s.m.copy_from_host(plan / "chaos-streams.json", f"{AGENTS}/chaos-streams.json")
    s.m.start_capture()
    rc = sweep(s, name, options, deadline)
    # chaos_observer.py reads the file itself; keep nothing here.
    window, _packets = s.m.stop_capture(required_bytes=65535, keep=lambda _packet: False)
    pcap = s.work / f"{name}.pcap"
    # nse.vm numbers its captures: this one is the newest.
    max(s.m.work.glob("capture-*.pcap"), key=lambda p: p.stat().st_mtime).replace(pcap)
    # The events and each NSE stream's log; a missing one fails the judgement.
    for file in ("events.jsonl", *(f"{stream}.log" for stream in chaos_observer.STREAMS)):
        s.fetch(f"/var/tmp/{name}-boundary/{file}", boundary / file)
    target = s.work / f"{name}-boundary-report.json"
    chaos_observer.check(pcap, boundary, plan / "stream-ids.json", target)
    report = json.loads(target.read_text())
    if window.window_complete is not True:
        report["accepted"], report["faults"] = False, []
        report["error"] = f"NSE cannot vouch for the capture window: {window.errors or window.beacons_missing}"
    if (sweep_log := s.work / f"{name}.log").exists():
        print("\n".join(line for line in sweep_log.read_text(errors="replace").splitlines() if SUMMARY.match(line)))
    return rc, report


def main(options: list[str]) -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    with scenario("chaos", work, cache=Path(cache) if cache else None) as s:
        if "--internal-faults" in options:
            load_watchdog_faults(s)
        rc, report = observed_sweep(s, "chaos", options, DEADLINE)
        s.check("sweep: its own audits", rc == 0, f"exit {rc}; see chaos.log")
        s.check("sweep: judged from outside", report["accepted"], report.get("error", "see chaos-boundary-report.json"))
        if rc is None:  # it may still be running, and it holds the guest
            return 1
        rc, report = observed_sweep(s, "seeded", ["--injection", SEED], 600)
        missed = seed_caught(rc, report) if rc is not None else "the sweep gave no result"
        s.check("seeded: an unrepaired table deletion leaks", missed is None, missed or "caught by both judges")
    return 1 if s.failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
