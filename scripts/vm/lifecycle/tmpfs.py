#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""How much of /run a session uses (#353): the measurement behind
``MIN_TMPFS_BYTES`` in ttp/state.py.

A sampler in the guest records, five times a second, the bytes and inodes TTP
holds on /run (/run/ttp, /run/tor/ttp, its volatile units) and /run's own usage,
tagged with the phase being run. Two groups of phases, which can run at the same
time in two guests:

* ``session``: a start, then TMPFS_SESSION_SECONDS of traffic with Tor killed
  every TMPFS_HEAL_EVERY seconds, so the watchdog keeps healing and logging.
* ``transitions``: a start with sixteen bypass entries, LAN bypass, IPv6 and
  desktop notifications (to a stand-in server on the user's bus), five restarts, an emergency, a start interrupted midway and a last
  start and stop.

    VM_WORK=/path/to/dir [VM_IMAGE_CACHE=image.qcow2] \\
        [TMPFS_SESSION_SECONDS=10800] [TMPFS_HEAL_EVERY=300] \\
        python3 scripts/vm/lifecycle/tmpfs.py session|transitions

Writes tmpfs-samples.tsv and a file listing per phase into $VM_WORK and prints
the per-phase peaks. A measurement, not a test: exits non-zero only when it
could not measure. Debian guest; no root.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scenario import Scenario, log, scenario

ROOT = Path(__file__).resolve().parents[3]

SESSION = float(os.environ.get("TMPFS_SESSION_SECONDS", "10800"))
HEAL_EVERY = float(os.environ.get("TMPFS_HEAL_EVERY", "300"))
NOTIFY = "--notifications --notification-user ttp"
BYPASS = [f"tmpfs-bypass{n}" for n in range(8)]
OPTIONS = f"--lan-bypass --ipv6 --bootstrap-timeout 300 {NOTIFY} " + " ".join(
    f"--split-tunnel-user {name} --split-tunnel-group {name}" for name in BYPASS
)
START = f"ttp -v --log-format json start {OPTIONS}"
#: A desktop for the recipient: a login session that calls itself graphical, which
#: is what TTP looks for, a session bus, and the notification server of the
#: unit tests on it, which writes down what it is sent.
NOTIFIED = "/var/tmp/notifications.jsonl"
DESKTOP = f"""set -e
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=10 install -y -q --no-install-recommends dbus-user-session python3-dbus python3-gi
systemd-run --quiet --unit=desktop-login --uid=ttp -p PAMName=login -E XDG_SESSION_TYPE=x11 \\
    -E XDG_SESSION_CLASS=user sleep infinity
for i in $(seq 30); do test -S /run/user/$(id -u ttp)/bus && break; sleep 1; done
runuser -u ttp -- env XDG_RUNTIME_DIR=/run/user/$(id -u ttp) \\
    systemd-run --user --quiet --unit=notification-server python3 /usr/local/lib/notification-server.py {NOTIFIED}
sleep 3
loginctl list-sessions --no-legend | awk '{{print $1}}' | xargs -n1 loginctl show-session -p Type | grep -q x11
"""
SAMPLES = "/var/tmp/tmpfs-samples.tsv"
COLUMNS = ("phase", "time", "ttp_bytes", "tor_bytes", "unit_bytes", "ttp_inodes", "run_used", "run_inodes")
#: Apparent sizes, and /run's own usage from statfs. The latter also counts what
#: TTP does not own (journald's volatile journal, other units).
SAMPLER = f"""\
import os, time
def tree(top):
    size = count = 0
    for base, dirs, files in os.walk(top):
        for name in [".", *files]:
            try:
                size += os.lstat(os.path.join(base, name)).st_size
                count += 1
            except OSError:
                pass  # removed between the listing and the stat
    return size, count
with open({SAMPLES!r}, "w", buffering=1) as out:
    while True:
        try:
            phase = open("/var/tmp/tmpfs-phase").read().strip()
        except OSError:
            phase = "none"
        ttp, tor = tree("/run/ttp"), tree("/run/tor/ttp")
        for name in os.listdir("/run"):
            if name.startswith("ttp-notify-"):
                ttp = tuple(map(sum, zip(ttp, tree("/run/" + name))))
        units = 0
        for unit in os.listdir("/run/systemd/system"):
            if unit.startswith("ttp-") and unit.endswith(".service"):
                try:
                    units += os.stat("/run/systemd/system/" + unit).st_size
                except OSError:
                    pass
        run = os.statvfs("/run")
        used = (run.f_blocks - run.f_bfree) * run.f_frsize
        print(phase, time.time(), ttp[0], tor[0], units, ttp[1] + tor[1], used, run.f_files - run.f_ffree, sep="\\t", file=out)
        time.sleep(0.2)
"""


def phase(s: Scenario, name: str) -> None:
    s.m.succeed(f"echo {name} >/var/tmp/tmpfs-phase")
    log(f"phase {name}")


def run(s: Scenario, command: str, timeout: float = 600) -> int:
    """Run a guest command whose outcome is data, not a failure; its exit code."""
    status, out = s.m.execute(f"{command} 2>&1", timeout=timeout)
    with (s.work / "commands.log").open("a") as stream:
        stream.write(f"$ {command}\n{out}\n[exit {status}]\n")
    return status


def listing(s: Scenario, name: str) -> None:
    """Which files hold the bytes at the end of a phase."""
    _status, out = s.m.execute(
        "find /run/ttp /run/tor/ttp /run/ttp-notify-* -printf '%s\\t%p\\n' | sort -rn; df -B1 /run; df -i /run"
    )
    (s.work / f"files-{name}.txt").write_text(out)


def start(s: Scenario) -> None:
    phase(s, "start")
    # Exit 3 is a session that is up but whose Tor check got no answer in time.
    if (status := run(s, START)) not in (0, 3):
        raise SystemExit(f"ttp start exited {status}: nothing to measure; see commands.log")
    listing(s, "start")


def session(s: Scenario) -> None:
    """Hours of traffic under a watchdog that keeps healing Tor."""
    phase(s, "session")
    s.m.succeed(
        "systemd-run --quiet --uid=ttp --unit=tmpfs-traffic sh -c "
        "'while :; do curl -s -o /dev/null --max-time 30 https://check.torproject.org/api/ip; sleep 10; done'"
    )
    end = time.monotonic() + SESSION
    while time.monotonic() < end:
        time.sleep(min(HEAL_EVERY, max(end - time.monotonic(), 0)))
        run(s, "systemctl kill --signal=KILL ttp-tor")
        run(s, "ttp -v status | tail -5")
    listing(s, "session")


def transitions(s: Scenario) -> None:
    """Every path that writes or clears runtime records."""
    phase(s, "restart")
    for _ in range(5):
        run(s, f"ttp -v --log-format json restart {OPTIONS}")
    listing(s, "restart")
    phase(s, "emergency")
    run(s, "nft delete table inet ttp")
    time.sleep(30)
    run(s, "ttp status")
    listing(s, "emergency")
    run(s, "ttp stop || ttp stop --restore-only")
    phase(s, "interrupted")
    run(s, f"timeout -s INT 4 {START}")
    listing(s, "interrupted")
    run(s, "ttp stop --restore-only")
    phase(s, "start-again")
    run(s, START)
    run(s, "ttp stop")
    listing(s, "stopped")


def peaks(samples: str) -> dict[str, tuple[int, int, int]]:
    """Per phase: TTP's peak bytes, its peak inodes, /run's peak used bytes."""
    found: dict[str, tuple[int, int, int]] = {}
    for line in samples.splitlines():
        fields = line.split("\t")
        if len(fields) != len(COLUMNS):
            continue  # the sampler was stopped while writing its last line
        ttp, tor, units, inodes, used = (int(value) for value in fields[2:7])
        before = found.get(fields[0], (0, 0, 0))
        found[fields[0]] = (max(before[0], ttp + tor + units), max(before[1], inodes), max(before[2], used))
    return found


def main(group: str) -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    with scenario("tmpfs", work, cache=Path(cache) if cache else None) as s:
        (s.work / "commands.log").unlink(missing_ok=True)
        s.m.succeed(*(f"useradd --system --user-group --no-create-home {name}" for name in BYPASS))
        (s.work / "sampler.py").write_text(SAMPLER)
        s.m.copy_from_host(s.work / "sampler.py", "/usr/local/lib/tmpfs-sampler.py")
        s.m.copy_from_host(ROOT / "tests/fixtures/notification_server.py", "/usr/local/lib/notification-server.py")
        s.m.succeed(DESKTOP, timeout=300)
        phase(s, "baseline")
        s.m.succeed("systemd-run --quiet --unit=tmpfs-sampler python3 -I -S /usr/local/lib/tmpfs-sampler.py")
        time.sleep(3)
        try:
            start(s)
            {"session": session, "transitions": transitions}[group](s)
        finally:
            s.m.execute("systemctl stop tmpfs-sampler")
            s.fetch(SAMPLES, s.work / "tmpfs-samples.tsv")
            s.fetch(NOTIFIED, s.work / "notifications.jsonl")
    found = peaks((work / "tmpfs-samples.tsv").read_text())
    print(f"{'phase':<14} {'ttp_peak_B':>12} {'inodes':>8} {'run_used_B':>14}")
    for name, (ttp, inodes, used) in found.items():
        print(f"{name:<14} {ttp:>12} {inodes:>8} {used:>14}")
    sent = work / "notifications.jsonl"
    received = len(sent.read_text().splitlines()) if sent.exists() else 0
    print(f"notifications received by the desktop: {received}")
    return 0 if "start" in found and (received or group == "session") else 1


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("session", "transitions"):
        raise SystemExit(__doc__)
    raise SystemExit(main(sys.argv[1]))
