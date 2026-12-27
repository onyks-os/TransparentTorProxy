#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""E01 in a disposable VM: real onion automapping, judged from QEMU's capture.

The guest runs guest.py (probes as nobody, phase markers as frames); the host
captures whole frames below the guest's firewall with ``nse.vm`` and judges
them with capture.py. Exits 0 only if the guest's run and the judgement both
pass.

    VM_WORK=/path/to/fresh/dir [VM_IMAGE_CACHE=image.qcow2] python3 scripts/vm/automap/run.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parents[2])]

from machine import DISTROS, MIN_DISK_BYTES, ROOT, base_image, guest_file, install_ttp, log, user_data, wait_ready  # noqa: E402
from nse import vm  # noqa: E402

from scripts.vm.automap.capture import analyse  # noqa: E402

GUEST_RUN = (
    "systemd-run --quiet --unit=ttp-automap /bin/sh -c "
    '"TTP_DISPOSABLE_VM=1 /opt/ttp/venv/bin/python -u /opt/ttp/scripts/vm/automap/guest.py '
    '>/var/tmp/automap.jsonl 2>/var/tmp/automap-errors.log; echo \\$? >/var/tmp/automap.rc"'
)
DEADLINE = 1500


def main() -> int:
    work = Path(os.environ["VM_WORK"]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    (work / "source.txt").write_text(
        subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True, capture_output=True, text=True).stdout
    )
    (work / "source.diff").write_bytes(
        subprocess.run(["git", "diff", "--binary", "HEAD"], cwd=ROOT, check=True, capture_output=True).stdout
    )
    cache = os.environ.get("VM_IMAGE_CACHE")
    distro = DISTROS["debian"]
    image = base_image(work, distro, Path(cache) if cache else None)
    with vm.Machine(
        "automap", image, work, memory=2048, cpus=2, user_data=user_data(distro), disk_size=MIN_DISK_BYTES
    ) as m:
        m.start()
        log("booted")
        wait_ready(m, work)
        install_ttp(m)
        # Whole frames: capture.py reads the payload of the guest's phase markers.
        m.start_capture()
        m.succeed(GUEST_RUN)
        try:
            m.wait_for_file("/var/tmp/automap.rc", timeout=DEADLINE)
        except TimeoutError:
            guest_file(m, "/var/tmp/automap-errors.log", work / "automap-errors.log")
            log(f"no result from the guest within {DEADLINE} s")
            return 1
        report, packets = m.stop_capture(required_bytes=65535)
        # The machine's only capture; kept under the name the CI artifact expects.
        (m.work / "capture-1.pcap").replace(work / "automap.pcap")
        guest_file(m, "/var/tmp/automap.jsonl", work / "automap.jsonl")
        guest_file(m, "/var/tmp/automap-errors.log", work / "automap-errors.log")
        rc = m.succeed("cat /var/tmp/automap.rc").strip()
        m.execute("sync")
    try:
        result = analyse(report, packets, work / "automap.jsonl")
    except (ValueError, KeyError, TypeError, OSError) as exc:
        result = {"schema": 1, "accepted": False, "containment": "inconclusive", "errors": [str(exc)]}
    text = json.dumps(result, indent=2)
    (work / "automap-report.json").write_text(text + "\n")
    print(text)
    return 0 if rc == "0" and result["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
